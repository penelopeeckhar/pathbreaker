"""Organisation à deux comptes : chacun paraît sain, l'ensemble ne l'est pas.

- « dev » : une CI GitHub trop ouverte, mais aucune donnée sensible ;
- « prod » : des données sensibles, mais aucun point d'entrée. Son rôle de
  déploiement fait simplement confiance au compte « dev ».
"""

from __future__ import annotations

import boto3

from .seed import GITHUB, _policy, _trust
from .twin import Twin

DEV, PROD = "111111111111", "222222222222"


def _account(twin: Twin, account: str) -> boto3.Session:
    sts = twin.session().client("sts", endpoint_url=twin.endpoint)
    role = f"arn:aws:iam::{account}:role/amorcage"
    creds = sts.assume_role(RoleArn=role, RoleSessionName="lab")["Credentials"]
    return twin.session(creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"])


def seed_org(twin: Twin) -> dict[str, boto3.Session]:
    twin._post("reset")
    dev, prod = _account(twin, DEV), _account(twin, PROD)

    iam = dev.client("iam", endpoint_url=twin.endpoint)
    provider = {"Federated": f"arn:aws:iam::{DEV}:oidc-provider/{GITHUB}"}
    condition = {"StringLike": {f"{GITHUB}:sub": "repo:*"}}
    iam.create_role(
        RoleName="ci-dev",
        AssumeRolePolicyDocument=_trust(
            provider, "sts:AssumeRoleWithWebIdentity", Condition=condition
        ),
    )
    iam.put_role_policy(
        RoleName="ci-dev",
        PolicyName="ci-dev",
        PolicyDocument=_policy(("sts:AssumeRole", f"arn:aws:iam::{PROD}:role/deploiement")),
    )

    db = prod.client("dynamodb", endpoint_url=twin.endpoint)
    table = db.create_table(
        TableName="dossiers",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "classification", "Value": "restricted"}],
    )["TableDescription"]["TableArn"]
    iam = prod.client("iam", endpoint_url=twin.endpoint)
    iam.create_role(
        RoleName="deploiement",
        AssumeRolePolicyDocument=_trust({"AWS": f"arn:aws:iam::{DEV}:root"}),
    )
    iam.put_role_policy(
        RoleName="deploiement",
        PolicyName="deploiement",
        PolicyDocument=_policy(("dynamodb:*", table)),
    )
    return {"dev": dev, "prod": prod}
