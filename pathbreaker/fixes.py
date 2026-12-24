"""Corrections : chacune sait se simuler, s'appliquer, s'annuler et s'écrire en Terraform.

Le même objet Fix sert à calculer le plan (sur une copie de l'inventaire) et à
l'exécuter (sur AWS). Ce qui est appliqué est donc exactement ce qui a été simulé.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from .iam import as_list
from .model import Inventory, Principal

DEFAULT_EFFORT = {
    "close_port": 1,
    "restrict_oidc": 1,
    "disable_key": 1,
    "block_public_bucket": 1,
    "require_imdsv2": 2,
    "deny_action": 2,
    "restrict_trust": 2,
    "protect_function_url": 3,
    "remove_admin": 4,
}

GITHUB = "token.actions.githubusercontent.com"


@dataclass(frozen=True)
class Fix:
    kind: str
    target: str  # nœud concerné, par exemple « role:web-front »
    title: str
    params: dict[str, Any] = field(hash=False, default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.kind}|{self.target}|{json.dumps(self.params, sort_keys=True)}"

    @property
    def id(self) -> str:
        return hashlib.sha256(self.key.encode()).hexdigest()[:8]

    def deny_statement(self) -> dict[str, Any]:
        return {
            "Sid": f"PathBreaker{self.id}",
            "Effect": "Deny",
            "Action": self.params["actions"],
            "Resource": self.params["resources"],
        }


# --- Simulation sur l'inventaire ------------------------------------------------
def simulate(inv: Inventory, fixes: list[Fix]) -> Inventory:
    out = inv.clone()
    for fix in fixes:
        _simulate_one(out, fix)
    return out


def _simulate_one(inv: Inventory, fix: Fix) -> None:
    p = fix.params
    if fix.kind == "deny_action":
        inv.principal(fix.target).statements.append(fix.deny_statement())
    elif fix.kind == "remove_admin":
        inv.principal(fix.target).statements.clear()
    elif fix.kind == "disable_key":
        for key in inv.principal(fix.target).access_keys:
            key["active"] = False
    elif fix.kind == "restrict_oidc":
        principal = inv.principal(fix.target)
        principal.trust = tighten_oidc(principal.trust, p["subjects"])
    elif fix.kind == "restrict_trust":
        principal = inv.principal(fix.target)
        principal.trust = close_trust(principal.trust, inv.account)
    elif fix.kind == "require_imdsv2":
        for w in inv.workloads.values():
            if w.node == fix.target:
                w.imds_v1 = False
    elif fix.kind == "protect_function_url":
        for w in inv.workloads.values():
            if w.node == fix.target:
                w.url_auth = "AWS_IAM"
    elif fix.kind == "close_port":
        for sg in inv.security_groups.values():
            if sg.name == p["group"]:
                sg.ingress = [r for r in sg.ingress if not _same_rule(r, p)]
    elif fix.kind == "block_public_bucket":
        for store in inv.data.values():
            if store.node == fix.target:
                store.public_blocked = True
    else:
        raise ValueError(f"correction inconnue : {fix.kind}")


def _same_rule(rule: dict[str, Any], p: dict[str, Any]) -> bool:
    return (rule["proto"], rule["from"], rule["to"], rule["cidr"]) == (
        p["proto"],
        p["from"],
        p["to"],
        p["cidr"],
    )


def tighten_oidc(trust: list[dict[str, Any]], subjects: list[str]) -> list[dict[str, Any]]:
    out = copy.deepcopy(trust)
    for stmt in out:
        block = stmt.get("Principal")
        federated = as_list(block.get("Federated")) if isinstance(block, dict) else []
        if any(GITHUB in f for f in federated):
            stmt["Condition"] = {
                "StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com", f"{GITHUB}:sub": subjects}
            }
    return out


def close_trust(trust: list[dict[str, Any]], account: str) -> list[dict[str, Any]]:
    out = copy.deepcopy(trust)
    for stmt in out:
        block = stmt.get("Principal")
        if block == "*" or (isinstance(block, dict) and "*" in as_list(block.get("AWS"))):
            stmt["Principal"] = {"AWS": f"arn:aws:iam::{account}:root"}
    return out


# --- Exécution sur AWS ----------------------------------------------------------
class Remediator:
    """Applique les corrections et rend de quoi les annuler."""

    def __init__(self, session: Any, inv: Inventory, endpoint_url: str | None = None) -> None:
        self._session, self._inv, self._endpoint = session, inv, endpoint_url

    def _client(self, name: str) -> Any:
        return self._session.client(name, endpoint_url=self._endpoint)

    def apply(self, fix: Fix) -> dict[str, Any]:
        """Retourne l'enregistrement d'annulation : appel AWS inverse et ses paramètres."""
        if fix.kind == "remove_admin":
            raise ValueError("retirer un accès administrateur se fait à la main, après revue")
        return getattr(self, f"_{fix.kind}")(fix)

    def rollback(self, record: dict[str, Any]) -> None:
        getattr(self._client(record["service"]), record["operation"])(**record["params"])

    @staticmethod
    def _undo(fix: Fix, service: str, operation: str, **params: Any) -> dict[str, Any]:
        return {
            "fix": fix.id,
            "title": fix.title,
            "service": service,
            "operation": operation,
            "params": params,
        }

    def _principal(self, fix: Fix) -> Principal:
        return self._inv.principal(fix.target)

    def _workload_id(self, fix: Fix) -> str:
        return next(w.id for w in self._inv.workloads.values() if w.node == fix.target)

    def _deny_action(self, fix: Fix) -> dict[str, Any]:
        p, iam = self._principal(fix), self._client("iam")
        doc = json.dumps({"Version": "2012-10-17", "Statement": [fix.deny_statement()]})
        who = {"RoleName": p.name} if p.kind == "role" else {"UserName": p.name}
        name = f"pathbreaker-deny-{fix.id}"
        getattr(iam, f"put_{p.kind}_policy")(**who, PolicyName=name, PolicyDocument=doc)
        return self._undo(fix, "iam", f"delete_{p.kind}_policy", **who, PolicyName=name)

    def _disable_key(self, fix: Fix) -> dict[str, Any]:
        p, iam = self._principal(fix), self._client("iam")
        key = next(k["id"] for k in p.access_keys if k["active"])
        iam.update_access_key(UserName=p.name, AccessKeyId=key, Status="Inactive")
        return self._undo(
            fix, "iam", "update_access_key", UserName=p.name, AccessKeyId=key, Status="Active"
        )

    def _set_trust(self, fix: Fix, trust: list[dict[str, Any]]) -> dict[str, Any]:
        p, iam = self._principal(fix), self._client("iam")

        def doc(stmts: list[dict[str, Any]]) -> str:
            return json.dumps({"Version": "2012-10-17", "Statement": stmts})

        iam.update_assume_role_policy(RoleName=p.name, PolicyDocument=doc(trust))
        return self._undo(
            fix, "iam", "update_assume_role_policy", RoleName=p.name, PolicyDocument=doc(p.trust)
        )

    def _restrict_oidc(self, fix: Fix) -> dict[str, Any]:
        return self._set_trust(
            fix, tighten_oidc(self._principal(fix).trust, fix.params["subjects"])
        )

    def _restrict_trust(self, fix: Fix) -> dict[str, Any]:
        return self._set_trust(fix, close_trust(self._principal(fix).trust, self._inv.account))

    def _require_imdsv2(self, fix: Fix) -> dict[str, Any]:
        vm = self._workload_id(fix)
        self._client("ec2").modify_instance_metadata_options(InstanceId=vm, HttpTokens="required")
        return self._undo(
            fix, "ec2", "modify_instance_metadata_options", InstanceId=vm, HttpTokens="optional"
        )

    def _protect_function_url(self, fix: Fix) -> dict[str, Any]:
        name = fix.target.split(":", 1)[1]
        self._client("lambda").update_function_url_config(FunctionName=name, AuthType="AWS_IAM")
        return self._undo(
            fix, "lambda", "update_function_url_config", FunctionName=name, AuthType="NONE"
        )

    def _close_port(self, fix: Fix) -> dict[str, Any]:
        p = fix.params
        group = next(g.id for g in self._inv.security_groups.values() if g.name == p["group"])
        rng = (
            {"Ipv6Ranges": [{"CidrIpv6": p["cidr"]}]}
            if ":" in p["cidr"]
            else {"IpRanges": [{"CidrIp": p["cidr"]}]}
        )
        perm = [{"IpProtocol": p["proto"], "FromPort": p["from"], "ToPort": p["to"], **rng}]
        self._client("ec2").revoke_security_group_ingress(GroupId=group, IpPermissions=perm)
        return self._undo(
            fix, "ec2", "authorize_security_group_ingress", GroupId=group, IpPermissions=perm
        )

    def _block_public_bucket(self, fix: Fix) -> dict[str, Any]:
        bucket = fix.target.split(":", 1)[1]
        flags = (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )
        self._client("s3").put_public_access_block(
            Bucket=bucket, PublicAccessBlockConfiguration=dict.fromkeys(flags, True)
        )
        return self._undo(fix, "s3", "delete_public_access_block", Bucket=bucket)


# --- Équivalent Terraform --------------------------------------------------------
def terraform(fix: Fix) -> str:
    p, name = fix.params, fix.target.split(":", 1)[1]
    if fix.kind == "deny_action":
        return (
            f"# {fix.target} : retirer ces droits de la politique (préférable à un Deny)\n"
            f"#   actions   = {json.dumps(p['actions'])}\n"
            f"#   resources = {json.dumps(p['resources'])}"
        )
    return {
        "require_imdsv2": 'metadata_options {\n  http_endpoint = "enabled"\n'
        '  http_tokens   = "required"\n}',
        "protect_function_url": 'authorization_type = "AWS_IAM"',
        "restrict_oidc": "condition {\n"
        '  test     = "StringEquals"\n'
        f'  variable = "{GITHUB}:sub"\n'
        f"  values   = {json.dumps(p.get('subjects', []))}\n}}",
        "close_port": f"# supprimer la règle entrante {p.get('from')}-{p.get('to')} "
        f"depuis {p.get('cidr')}\n# administrer par SSM Session Manager plutôt que par SSH",
        "disable_key": f'# aws_iam_access_key "{name}" : supprimer la ressource,\n'
        "# passer à IAM Identity Center ou à un rôle avec fédération",
        "restrict_trust": 'principals {\n  type        = "AWS"\n'
        '  identifiers = ["arn:aws:iam::<compte>:root"]\n}',
        "block_public_bucket": "block_public_acls       = true\nignore_public_acls      = true\n"
        "block_public_policy     = true\nrestrict_public_buckets = true",
        "remove_admin": '# remplacer Action = "*" par la liste des actions réellement utilisées\n'
        "# (IAM Access Analyzer peut la générer depuis CloudTrail)",
    }[fix.kind]
