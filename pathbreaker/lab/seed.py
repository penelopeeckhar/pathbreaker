"""Crée l'environnement « demo-sante » par API, sans Terraform.

Même contenu que infra/modules/platform : la CI vérifie que les deux donnent les
mêmes chemins d'attaque. Toutes les données sont fictives.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any

import boto3

GITHUB = "token.actions.githubusercontent.com"
PATIENTS = "demo-patients-records"
CANARY = "FAUX DOSSIER PATIENT - donnee fictive de demonstration"


def _policy(*stmts: tuple[Any, Any]) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": a, "Resource": r} for a, r in stmts],
        }
    )


def _trust(principal: dict[str, str], action: str = "sts:AssumeRole", **extra: Any) -> str:
    stmt = {"Effect": "Allow", "Principal": principal, "Action": action, **extra}
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def seed(
    session: boto3.Session, endpoint: str, hardened: bool = False
) -> dict[str, dict[str, str]]:
    """Remplit le compte et rend les clés d'accès créées (utiles au rejeu d'attaque)."""

    def client(name: str) -> Any:
        return session.client(name, endpoint_url=endpoint)

    iam, ec2, s3 = client("iam"), client("ec2"), client("s3")
    lam, kms, sm, ct = (
        client("lambda"),
        client("kms"),
        client("secretsmanager"),
        client("cloudtrail"),
    )
    region = session.region_name
    account = client("sts").get_caller_identity()["Account"]
    root = {"AWS": f"arn:aws:iam::{account}:root"}

    # --- Données ---
    key = kms.create_key(
        Description="Dossiers patients",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": root, "Action": "kms:*", "Resource": "*"}
                ],
            }
        ),
    )["KeyMetadata"]["Arn"]
    kms.create_alias(AliasName="alias/patients", TargetKeyId=key)
    where = {"CreateBucketConfiguration": {"LocationConstraint": region}}
    for bucket, level in ((PATIENTS, "restricted"), ("demo-site-assets", "public"), ("demo-audit-logs", "internal")):  # fmt: skip
        s3.create_bucket(Bucket=bucket, **where)
        s3.put_bucket_tagging(
            Bucket=bucket, Tagging={"TagSet": [{"Key": "classification", "Value": level}]}
        )
        if level != "public":
            s3.put_public_access_block(
                Bucket=bucket,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
    s3.put_bucket_encryption(
        Bucket=PATIENTS,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": key,
                    }
                }
            ]
        },
    )
    s3.put_object(Bucket=PATIENTS, Key="exports/dossier-0001.txt", Body=CANARY)
    s3.put_bucket_policy(
        Bucket="demo-site-assets",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo-site-assets/*",
                    }
                ],
            }
        ),
    )
    for name, level in (("prod/db-master", "restricted"), ("bi/lecture-seule", "internal")):
        sm.create_secret(
            Name=name,
            SecretString=json.dumps({"password": "valeur-fictive"}),
            Tags=[{"Key": "classification", "Value": level}],
        )
    ct.create_trail(Name="demo-trail", S3BucketName="demo-audit-logs", IsMultiRegionTrail=True)
    ct.start_logging(Name="demo-trail")

    # --- Identités ---
    def role(name: str, trust: str, policy: str) -> str:
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        iam.put_role_policy(RoleName=name, PolicyName=name, PolicyDocument=policy)
        return arn

    patients = [("s3:GetObject", f"arn:aws:s3:::{PATIENTS}/*"), ("kms:Decrypt", key)]
    web = [("s3:GetObject", "arn:aws:s3:::demo-site-assets/*")]
    if not hardened:
        web.append(("sts:AssumeRole", f"arn:aws:iam::{account}:role/support-*"))
    role("web-front", _trust({"Service": "ec2.amazonaws.com"}), _policy(*web))
    role("intranet", _trust({"Service": "ec2.amazonaws.com"}), _policy(("s3:*", "arn:aws:s3:::demo-site-assets/*")))  # fmt: skip
    role("support-ops", _trust(root), _policy(*patients, ("ssm:StartSession", "*")))
    resize: list[tuple[Any, Any]] = [(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::demo-site-assets/*")]  # fmt: skip
    if not hardened:
        resize.append((["lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole"], "*"))
    resize_arn = role("image-resize", _trust({"Service": "lambda.amazonaws.com"}), _policy(*resize))
    batch_arn = role(
        "batch-export", _trust({"Service": "lambda.amazonaws.com"}), _policy(*patients)
    )

    provider = iam.create_open_id_connect_provider(
        Url=f"https://{GITHUB}",
        ClientIDList=["sts.amazonaws.com"],
        ThumbprintList=["ffffffffffffffffffffffffffffffffffffffff"],
    )["OpenIDConnectProviderArn"]
    condition: dict[str, Any] = {"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}}
    if hardened:
        condition["StringEquals"][f"{GITHUB}:sub"] = "repo:demo-sante/infra:environment:production"
    else:
        condition["StringLike"] = {f"{GITHUB}:sub": "repo:*"}
    iam.create_role(
        RoleName="ci-deploy",
        AssumeRolePolicyDocument=_trust(
            {"Federated": provider}, "sts:AssumeRoleWithWebIdentity", Condition=condition
        ),
    )
    policy_arn = f"arn:aws:iam::{account}:policy/ci-deploy"
    iam.create_policy(
        PolicyName="ci-deploy",
        PolicyDocument=_policy(
            (["s3:PutObject", "s3:DeleteObject"], "arn:aws:s3:::demo-site-assets/*"),
            (["iam:CreatePolicyVersion", "iam:GetPolicy"], policy_arn),
        ),
    )
    iam.attach_role_policy(RoleName="ci-deploy", PolicyArn=policy_arn)

    iam.create_user(UserName="presta-bi")
    iam.put_user_policy(
        UserName="presta-bi",
        PolicyName="presta-bi",
        PolicyDocument=_policy(
            ("secretsmanager:GetSecretValue", "*"),
            ("lambda:UpdateFunctionCode", f"arn:aws:lambda:{region}:{account}:function:batch-*"),
        ),
    )
    keys = {}
    if not hardened:
        created = iam.create_access_key(UserName="presta-bi")["AccessKey"]
        keys["presta-bi"] = {"id": created["AccessKeyId"], "secret": created["SecretAccessKey"]}

    # --- Réseau et calcul ---
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    gateway = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    image = ec2.describe_images()["Images"][0]["ImageId"]
    ssh = () if hardened else (22,)
    for name, public, ports in (("web-front", True, (443, *ssh)), ("intranet", False, ssh)):
        sg = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
        for port in ports:
            ec2.authorize_security_group_ingress(
                GroupId=sg, IpProtocol="tcp", FromPort=port, ToPort=port, CidrIp="0.0.0.0/0"
            )
        iam.create_instance_profile(InstanceProfileName=name)
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
        ec2.run_instances(
            ImageId=image,
            InstanceType="t3.micro",
            MinCount=1,
            MaxCount=1,
            IamInstanceProfile={"Name": name},
            NetworkInterfaces=[
                {
                    "DeviceIndex": 0,
                    "SubnetId": subnet,
                    "Groups": [sg],
                    "AssociatePublicIpAddress": public,
                }
            ],
            MetadataOptions={
                "HttpTokens": "required" if hardened else "optional",
                "HttpEndpoint": "enabled",
            },
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}
            ],
        )
    for name, arn in (("image-resize", resize_arn), ("batch-export", batch_arn)):
        lam.create_function(
            FunctionName=name,
            Runtime="python3.13",
            Role=arn,
            Handler="index.handler",
            Code={"ZipFile": _zip()},
        )
    lam.create_function_url_config(
        FunctionName="image-resize", AuthType="AWS_IAM" if hardened else "NONE"
    )
    return keys
