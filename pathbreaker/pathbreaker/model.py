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

    @property
    def node(self) -> str:
        return f"{self.kind}:{self.name}"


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

    @property
    def node(self) -> str:
        return f"{self.kind}:{self.name}"


@dataclass
class SecurityGroup:
    id: str
    name: str
    ingress: list[dict[str, Any]] = field(default_factory=list)  # {proto, from, to, cidr}


@dataclass
class DataStore:
    arn: str
    name: str
    kind: str  # "s3" ou "secret"
    classification: str = "internal"
    policy: list[dict[str, Any]] = field(default_factory=list)
    kms_key: str | None = None
    public_blocked: bool = True
    tls_only: bool = False
    rotation: bool = False

    @property
    def node(self) -> str:
        return f"{self.kind}:{self.name}"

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
        )
