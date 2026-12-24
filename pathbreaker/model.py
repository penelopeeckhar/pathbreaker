"""Inventaire normalisé d'un compte AWS.

Tout le moteur travaille sur cet objet, jamais sur l'API AWS. On peut donc le
sauvegarder en JSON, le comparer entre deux branches Git, ou y simuler une
correction sans toucher au cloud.
"""

from __future__ import annotations

import copy
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SENSITIVE = {"restricted", "confidential"}


def node(kind: str, name: str, scope: str = "") -> str:
    """Identifiant stable d'un nœud. `scope` nomme le compte quand on en analyse plusieurs."""
    return f"{kind}:{name}@{scope}" if scope else f"{kind}:{name}"


def node_name(value: str) -> str:
    """Nom AWS d'origine : « role:app@prod#web » donne « app »."""
    return value.split(":", 1)[1].split("#")[0].split("@")[0]


def account_of(arn: str) -> str:
    return arn.split(":")[4]


@dataclass
class Principal:
    arn: str
    name: str
    kind: str  # "role" ou "user"
    statements: list[dict[str, Any]] = field(default_factory=list)
    managed_policies: list[str] = field(default_factory=list)  # ARN des politiques client attachées
    boundary: list[dict[str, Any]] | None = None
    trust: list[dict[str, Any]] = field(default_factory=list)
    access_keys: list[dict[str, Any]] = field(default_factory=list)  # {id, active, age_days}
    scope: str = ""

    @property
    def node(self) -> str:
        return node(self.kind, self.name, self.scope)

    @property
    def account(self) -> str:
        return account_of(self.arn)


@dataclass
class Workload:
    id: str
    name: str
    kind: str  # "ec2" ou "lambda"
    arn: str
    role_arn: str | None = None
    public_ip: bool = False
    imds_v1: bool = False
    security_groups: list[str] = field(default_factory=list)
    url_auth: str | None = None  # None (pas d'URL), "NONE" ou "AWS_IAM"
    internet_route: bool = True  # route 0.0.0.0/0 vers une passerelle Internet
    nacl: list[dict[str, Any]] = field(
        default_factory=list
    )  # {number, allow, proto, from, to, cidr}
    scope: str = ""

    @property
    def node(self) -> str:
        return node(self.kind, self.name, self.scope)


@dataclass
class SecurityGroup:
    id: str
    name: str
    ingress: list[dict[str, Any]] = field(default_factory=list)  # {proto, from, to, cidr}


@dataclass
class DataStore:
    arn: str
    name: str
    kind: str  # "s3", "secret", "dynamodb" ou "rds"
    classification: str = "internal"
    policy: list[dict[str, Any]] = field(default_factory=list)
    kms_key: str | None = None
    public_blocked: bool = True
    tls_only: bool = False
    rotation: bool = False
    public_acl: bool = False
    encrypted: bool = True
    port: int | None = None  # bases RDS seulement
    public_endpoint: bool = False
    security_groups: list[str] = field(default_factory=list)
    account: str = ""
    scope: str = ""

    @property
    def node(self) -> str:
        return node(self.kind, self.name, self.scope)

    @property
    def sensitive(self) -> bool:
        return self.classification in SENSITIVE


@dataclass
class Key:
    arn: str
    name: str = ""
    policy: list[dict[str, Any]] = field(default_factory=list)
    rotation: bool = False


@dataclass
class Trail:
    name: str
    multi_region: bool
    log_validation: bool
    kms: bool
    logging: bool


@dataclass
class Inventory:
    account: str
    region: str
    principals: dict[str, Principal] = field(default_factory=dict)
    workloads: dict[str, Workload] = field(default_factory=dict)
    security_groups: dict[str, SecurityGroup] = field(default_factory=dict)
    data: dict[str, DataStore] = field(default_factory=dict)
    keys: dict[str, Key] = field(default_factory=dict)
    trails: list[Trail] = field(default_factory=list)
    scps: list[dict[str, Any]] = field(default_factory=list)
    # Analyse multi-comptes : nom du compte -> numéro, et SCP propres à chaque compte.
    accounts: dict[str, str] = field(default_factory=dict)
    account_scps: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def scps_for(self, account: str) -> list[dict[str, Any]]:
        return self.account_scps.get(account, self.scps)

    def clone(self) -> Inventory:
        return copy.deepcopy(self)

    def principal(self, node: str) -> Principal:
        return next(p for p in self.principals.values() if p.node == node)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(asdict(self), indent=2, sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> Inventory:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            account=raw["account"],
            region=raw["region"],
            principals={k: Principal(**v) for k, v in raw["principals"].items()},
            workloads={k: Workload(**v) for k, v in raw["workloads"].items()},
            security_groups={k: SecurityGroup(**v) for k, v in raw["security_groups"].items()},
            data={k: DataStore(**v) for k, v in raw["data"].items()},
            keys={k: Key(**v) for k, v in raw["keys"].items()},
            trails=[Trail(**t) for t in raw["trails"]],
            scps=raw["scps"],
            accounts=raw.get("accounts", {}),
            account_scps=raw.get("account_scps", {}),
        )


def merge(inventories: dict[str, Inventory]) -> Inventory:
    """Réunit plusieurs comptes, pour voir les chemins qui passent de l'un à l'autre.

    Chaque compte est collecté séparément, avec son propre accès en lecture seule.
    """
    first = next(iter(inventories.values()))
    out = Inventory(account=first.account, region=first.region)
    for scope, source in inventories.items():
        inv = source.clone()
        if inv.account in out.account_scps:
            raise ValueError(f"compte {inv.account} fourni deux fois")
        out.accounts[scope] = inv.account
        out.account_scps[inv.account] = inv.scps
        for item in (*inv.principals.values(), *inv.workloads.values(), *inv.data.values()):
            item.scope = scope
        for group in inv.security_groups.values():
            group.name = f"{group.name}@{scope}"
        out.principals |= inv.principals
        out.workloads |= {f"{scope}/{k}": w for k, w in inv.workloads.items()}
        out.security_groups |= inv.security_groups
        out.data |= inv.data
        out.keys |= inv.keys
        out.trails += inv.trails
    return out
