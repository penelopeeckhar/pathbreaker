"""Collecteur AWS en lecture seule (Describe / Get / List uniquement).

Fonctionne à l'identique sur un vrai compte et sur le jumeau simulé : seul
`endpoint_url` change. Les droits nécessaires sont dans docs/collector-policy.json.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import boto3
from botocore.exceptions import ClientError

from .iam import statements
from .model import DataStore, Inventory, Key, Principal, SecurityGroup, Trail, Workload

ABSENT = {
    "NoSuchBucketPolicy",
    "NoSuchPublicAccessBlockConfiguration",
    "NoSuchTagSet",
    "ServerSideEncryptionConfigurationNotFoundError",
    "ResourceNotFoundException",
    "PolicyNotFoundException",
    "OwnershipControlsNotFoundError",
}


def _doc(value: Any) -> dict[str, Any]:
    """boto3 décode les politiques IAM en dict, d'autres API renvoient du texte."""
    if isinstance(value, str):
        return json.loads(unquote(value)) if value else {}
    return value or {}


def _optional(call: Any, **kwargs: Any) -> dict[str, Any]:
    """Renvoie {} si l'objet n'existe pas. Un refus d'accès, lui, doit rester visible."""
    try:
        return call(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ABSENT:
            return {}
        raise


def _tag(tags: list[dict[str, str]] | None, key: str, default: str = "") -> str:
    return next((t["Value"] for t in tags or [] if t["Key"] == key), default)


class Collector:
    def __init__(self, session: boto3.Session, endpoint_url: str | None = None) -> None:
        self._session, self._endpoint = session, endpoint_url

    def _client(self, name: str) -> Any:
        return self._session.client(name, endpoint_url=self._endpoint)

    def collect(self, scp_dir: str | Path | None = None) -> Inventory:
        account = self._client("sts").get_caller_identity()["Account"]
        inv = Inventory(account=account, region=self._session.region_name)
        self._iam(inv)
        self._ec2(inv)
        self._lambda(inv)
        self._s3(inv)
        self._secrets(inv)
        self._dynamodb(inv)
        self._rds(inv)
        for store in inv.data.values():
            store.account = inv.account
        self._kms(inv)
        self._trails(inv)
        if scp_dir:
            for file in sorted(Path(scp_dir).glob("*.json")):
                inv.scps.append(json.loads(file.read_text(encoding="utf-8")))
        return inv

    # --- IAM -----------------------------------------------------------------
    def _iam(self, inv: Inventory) -> None:
        iam = self._client("iam")
        cache: dict[str, list[dict[str, Any]]] = {}

        def managed(arn: str) -> list[dict[str, Any]]:
            if arn not in cache:
                version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
                doc = iam.get_policy_version(PolicyArn=arn, VersionId=version)
                cache[arn] = statements(_doc(doc["PolicyVersion"]["Document"]))
            return cache[arn]

        def attached(principal: Principal, listing: str, **kw: str) -> None:
            for page in iam.get_paginator(listing).paginate(**kw):
                for pol in page["AttachedPolicies"]:
                    principal.statements += managed(pol["PolicyArn"])
                    if f"::{inv.account}:" in pol["PolicyArn"]:
                        principal.managed_policies.append(pol["PolicyArn"])

        def inline(principal: Principal, listing: str, getter: Any, **kw: str) -> None:
            for page in iam.get_paginator(listing).paginate(**kw):
                for name in page["PolicyNames"]:
                    doc = getter(**kw, PolicyName=name)["PolicyDocument"]
                    principal.statements += statements(_doc(doc))

        for page in iam.get_paginator("list_roles").paginate():
            for item in page["Roles"]:
                if item["Path"].startswith("/aws-service-role/"):
                    continue
                name = item["RoleName"]
                detail = iam.get_role(RoleName=name)["Role"]
                role = Principal(item["Arn"], name, "role")
                role.trust = statements(_doc(detail["AssumeRolePolicyDocument"]))
                if limit := detail.get("PermissionsBoundary"):
                    role.boundary = managed(limit["PermissionsBoundaryArn"])
                attached(role, "list_attached_role_policies", RoleName=name)
                inline(role, "list_role_policies", iam.get_role_policy, RoleName=name)
                inv.principals[role.arn] = role

        for page in iam.get_paginator("list_users").paginate():
            for item in page["Users"]:
                name = item["UserName"]
                detail = iam.get_user(UserName=name)["User"]
                user = Principal(item["Arn"], name, "user")
                if limit := detail.get("PermissionsBoundary"):
                    user.boundary = managed(limit["PermissionsBoundaryArn"])
                attached(user, "list_attached_user_policies", UserName=name)
                inline(user, "list_user_policies", iam.get_user_policy, UserName=name)
                for group in iam.list_groups_for_user(UserName=name)["Groups"]:
                    gname = group["GroupName"]
                    attached(user, "list_attached_group_policies", GroupName=gname)
                    inline(user, "list_group_policies", iam.get_group_policy, GroupName=gname)
                for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                    age = (datetime.now(UTC) - key["CreateDate"]).days
                    user.access_keys.append(
                        {
                            "id": key["AccessKeyId"],
                            "active": key["Status"] == "Active",
                            "age_days": age,
                        }
                    )
                inv.principals[user.arn] = user

    # --- Calcul et réseau ------------------------------------------------------
    def _ec2(self, inv: Inventory) -> None:
        ec2, iam = self._client("ec2"), self._client("iam")
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for sg in page["SecurityGroups"]:
                group = SecurityGroup(sg["GroupId"], sg["GroupName"])
                for perm in sg["IpPermissions"]:
                    cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
                    cidrs += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
                    for cidr in cidrs:
                        group.ingress.append(
                            {
                                "proto": perm["IpProtocol"],
                                "from": perm.get("FromPort", 0),
                                "to": perm.get("ToPort", 65535),
                                "cidr": cidr,
                            }
                        )
                inv.security_groups[group.id] = group
        routed, nacls = self._network(ec2)
        for page in ec2.get_paginator("describe_instances").paginate():
            for reservation in page["Reservations"]:
                for vm in reservation["Instances"]:
                    if vm["State"]["Name"] == "terminated":
                        continue
                    role = None
                    if profile := vm.get("IamInstanceProfile"):
                        pname = profile["Arn"].split("/")[-1]
                        roles = iam.get_instance_profile(InstanceProfileName=pname)
                        found = roles["InstanceProfile"]["Roles"]
                        role = found[0]["Arn"] if found else None
                    meta = vm.get("MetadataOptions", {})
                    enabled = meta.get("HttpEndpoint", "enabled") == "enabled"
                    vid = vm["InstanceId"]
                    # Les groupes peuvent être portés par n'importe quelle interface réseau.
                    groups = {g["GroupId"] for g in vm.get("SecurityGroups", [])}
                    for eni in vm.get("NetworkInterfaces", []):
                        groups |= {g["GroupId"] for g in eni.get("Groups", [])}
                    subnet, vpc = vm.get("SubnetId"), vm.get("VpcId")
                    inv.workloads[vid] = Workload(
                        id=vid,
                        name=_tag(vm.get("Tags"), "Name", vid),
                        kind="ec2",
                        arn=f"arn:aws:ec2:{inv.region}:{inv.account}:instance/{vid}",
                        role_arn=role,
                        public_ip=bool(vm.get("PublicIpAddress")),
                        imds_v1=enabled and meta.get("HttpTokens", "optional") != "required",
                        security_groups=sorted(groups),
                        internet_route=routed.get(subnet, routed.get(vpc, False)),
                        nacl=nacls.get(subnet, []),
                    )

    @staticmethod
    def _network(ec2: Any) -> tuple[dict[str, bool], dict[str, list[dict[str, Any]]]]:
        """Pour chaque sous-réseau : mène-t-il à Internet, et quelles règles NACL entrantes ?

        Un sous-réseau sans table associée suit la table principale du VPC, d'où
        la seconde clé possible (identifiant du VPC).
        """
        routed: dict[str, bool] = {}
        for page in ec2.get_paginator("describe_route_tables").paginate():
            for table in page["RouteTables"]:
                public = any(
                    r.get("GatewayId", "").startswith("igw-")
                    and (r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock"))
                    in ("0.0.0.0/0", "::/0")
                    for r in table["Routes"]
                )
                for link in table["Associations"]:
                    routed[link.get("SubnetId") or table["VpcId"]] = public
        nacls: dict[str, list[dict[str, Any]]] = {}
        for page in ec2.get_paginator("describe_network_acls").paginate():
            for acl in page["NetworkAcls"]:
                rules = [
                    {
                        "number": e["RuleNumber"],
                        "allow": e["RuleAction"] == "allow",
                        "proto": str(e["Protocol"]),
                        "from": e.get("PortRange", {}).get("From", 0),
                        "to": e.get("PortRange", {}).get("To", 65535),
                        "cidr": e.get("CidrBlock") or e.get("Ipv6CidrBlock", ""),
                    }
                    for e in acl["Entries"]
                    if not e["Egress"]
                ]
                for link in acl["Associations"]:
                    nacls[link["SubnetId"]] = rules
        return routed, nacls

    def _lambda(self, inv: Inventory) -> None:
        client = self._client("lambda")
        for page in client.get_paginator("list_functions").paginate():
            for fn in page["Functions"]:
                url = _optional(client.get_function_url_config, FunctionName=fn["FunctionName"])
                inv.workloads[fn["FunctionArn"]] = Workload(
                    id=fn["FunctionArn"],
                    name=fn["FunctionName"],
                    kind="lambda",
                    arn=fn["FunctionArn"],
                    role_arn=fn["Role"],
                    url_auth=url.get("AuthType"),
                )

    # --- Données ---------------------------------------------------------------
    def _s3(self, inv: Inventory) -> None:
        s3 = self._client("s3")
        for bucket in s3.list_buckets()["Buckets"]:
            name = bucket["Name"]
            policy = _optional(s3.get_bucket_policy, Bucket=name).get("Policy")
            tags = _optional(s3.get_bucket_tagging, Bucket=name).get("TagSet")
            pab = _optional(s3.get_public_access_block, Bucket=name)
            flags = pab.get("PublicAccessBlockConfiguration", {})
            enc = _optional(s3.get_bucket_encryption, Bucket=name)
            key = None
            for rule in enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", []):
                key = rule["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID", key)
            stmts = statements(_doc(policy))
            owner = _optional(s3.get_bucket_ownership_controls, Bucket=name)
            rules = owner.get("OwnershipControls", {}).get("Rules", [])
            acl_off = any(r["ObjectOwnership"] == "BucketOwnerEnforced" for r in rules)
            public_acl = any(
                g["Grantee"].get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers"))
                for g in s3.get_bucket_acl(Bucket=name)["Grants"]
            )
            store = DataStore(
                arn=f"arn:aws:s3:::{name}",
                name=name,
                kind="s3",
                classification=_tag(tags, "classification", "internal"),
                policy=stmts,
                kms_key=key,
                public_blocked=bool(flags.get("RestrictPublicBuckets")),
                public_acl=public_acl and not acl_off and not flags.get("IgnorePublicAcls"),
                tls_only=any(
                    s["Effect"] == "Deny" and "aws:SecureTransport" in json.dumps(s) for s in stmts
                ),
            )
            inv.data[store.arn] = store

    def _secrets(self, inv: Inventory) -> None:
        sm = self._client("secretsmanager")
        for page in sm.get_paginator("list_secrets").paginate():
            for item in page["SecretList"]:
                policy = _optional(sm.get_resource_policy, SecretId=item["ARN"])
                inv.data[item["ARN"]] = DataStore(
                    arn=item["ARN"],
                    name=item["Name"],
                    kind="secret",
                    classification=_tag(item.get("Tags"), "classification", "internal"),
                    policy=statements(_doc(policy.get("ResourcePolicy"))),
                    kms_key=item.get("KmsKeyId"),
                    rotation=bool(item.get("RotationEnabled")),
                )

    def _dynamodb(self, inv: Inventory) -> None:
        db = self._client("dynamodb")
        for page in db.get_paginator("list_tables").paginate():
            for name in page["TableNames"]:
                table = db.describe_table(TableName=name)["Table"]
                arn = table["TableArn"]
                tags = db.list_tags_of_resource(ResourceArn=arn).get("Tags")
                policy = _optional(db.get_resource_policy, ResourceArn=arn).get("Policy")
                inv.data[arn] = DataStore(
                    arn=arn,
                    name=name,
                    kind="dynamodb",
                    classification=_tag(tags, "classification", "internal"),
                    policy=statements(_doc(policy)),
                    kms_key=table.get("SSEDescription", {}).get("KMSMasterKeyArn"),
                )

    def _rds(self, inv: Inventory) -> None:
        rds = self._client("rds")
        for page in rds.get_paginator("describe_db_instances").paginate():
            for db in page["DBInstances"]:
                groups = [g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups", [])]
                inv.data[db["DBInstanceArn"]] = DataStore(
                    arn=db["DBInstanceArn"],
                    name=db["DBInstanceIdentifier"],
                    kind="rds",
                    classification=_tag(db.get("TagList"), "classification", "internal"),
                    kms_key=db.get("KmsKeyId"),
                    encrypted=bool(db.get("StorageEncrypted")),
                    port=db.get("Endpoint", {}).get("Port"),
                    public_endpoint=bool(db.get("PubliclyAccessible")),
                    security_groups=[g for g in groups if g in inv.security_groups],
                )

    def _kms(self, inv: Inventory) -> None:
        kms = self._client("kms")
        aliases = {
            a["TargetKeyId"]: a["AliasName"].removeprefix("alias/")
            for page in kms.get_paginator("list_aliases").paginate()
            for a in page["Aliases"]
            if "TargetKeyId" in a
        }
        for page in kms.get_paginator("list_keys").paginate():
            for item in page["Keys"]:
                meta = kms.describe_key(KeyId=item["KeyId"])["KeyMetadata"]
                if meta["KeyManager"] != "CUSTOMER" or meta["KeyState"] != "Enabled":
                    continue
                policy = kms.get_key_policy(KeyId=item["KeyId"], PolicyName="default")["Policy"]
                rotation = kms.get_key_rotation_status(KeyId=item["KeyId"])["KeyRotationEnabled"]
                name = aliases.get(item["KeyId"], item["KeyId"])
                inv.keys[meta["Arn"]] = Key(meta["Arn"], name, statements(_doc(policy)), rotation)
        for store in inv.data.values():  # un identifiant court devient un ARN complet
            if store.kms_key and not store.kms_key.startswith("arn:"):
                store.kms_key = f"arn:aws:kms:{inv.region}:{inv.account}:key/{store.kms_key}"

    def _trails(self, inv: Inventory) -> None:
        ct = self._client("cloudtrail")
        for item in ct.describe_trails()["trailList"]:
            status = ct.get_trail_status(Name=item["TrailARN"])
            inv.trails.append(
                Trail(
                    name=item["Name"],
                    multi_region=bool(item.get("IsMultiRegionTrail")),
                    log_validation=bool(item.get("LogFileValidationEnabled")),
                    kms=bool(item.get("KmsKeyId")),
                    logging=bool(status.get("IsLogging")),
                )
            )
