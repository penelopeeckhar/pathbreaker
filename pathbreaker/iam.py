"""Évaluateur de politiques IAM.

Reproduit l'ordre de décision d'AWS pour un seul compte :
refus explicite, puis SCP, permissions boundary, politique d'identité et
politique de ressource.

Parti pris : en cas de doute on garde le chemin. Une condition que l'on ne sait
pas évaluer rend un Allow « conditionnel » et n'est jamais comptée comme un Deny.
L'outil peut donc signaler un chemin de trop, mais il ne masque pas un accès à
cause d'une condition inconnue.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from enum import Enum
from functools import lru_cache
from typing import Any

from .model import Inventory, Principal


class Decision(Enum):
    DENY = "deny"
    ALLOW = "allow"
    CONDITIONAL = "conditional"
    NONE = "none"

    @property
    def granted(self) -> bool:
        return self in (Decision.ALLOW, Decision.CONDITIONAL)


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(document: dict[str, Any] | None) -> list[dict[str, Any]]:
    return as_list((document or {}).get("Statement"))


@lru_cache(maxsize=8192)
def _compile(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    # ${aws:username} et autres variables : inconnues ici, donc traitées comme « * ».
    pattern = re.sub(r"\$\{[^}]+\}", "*", pattern)
    regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(regex + r"\Z", re.IGNORECASE | re.DOTALL if ignore_case else re.DOTALL)


def wildcard(pattern: str, value: str, ignore_case: bool = False) -> bool:
    return _compile(pattern, ignore_case).match(value) is not None


def _condition(block: dict[str, dict[str, Any]] | None, ctx: dict[str, str]) -> bool | None:
    """True / False si la condition est évaluable, None sinon."""
    unknown = False
    lowered = {k.lower(): v for k, v in ctx.items()}
    for operator, tests in (block or {}).items():
        op = operator.lower()
        optional = op.endswith("ifexists")
        op = op.removesuffix("ifexists")
        for key, expected in tests.items():
            actual = lowered.get(key.lower())
            if actual is None:
                if not optional:
                    unknown = True
                continue
            values = [str(v) for v in as_list(expected)]
            if op == "stringequals":
                ok = actual in values
            elif op == "stringequalsignorecase":
                ok = actual.lower() in [v.lower() for v in values]
            elif op in ("stringlike", "arnlike", "arnequals"):
                ok = any(wildcard(v, actual) for v in values)
            elif op == "stringnotequals":
                ok = actual not in values
            elif op in ("stringnotlike", "arnnotlike", "arnnotequals"):
                ok = not any(wildcard(v, actual) for v in values)
            elif op == "bool":
                ok = actual.lower() in [v.lower() for v in values]
            else:
                unknown = True
                continue
            if not ok:
                return False
    return None if unknown else True


def _covers(stmt: dict[str, Any], action: str, resource: str) -> bool:
    if "NotAction" in stmt:
        if any(wildcard(a, action, True) for a in as_list(stmt["NotAction"])):
            return False
    elif not any(wildcard(a, action, True) for a in as_list(stmt.get("Action"))):
        return False
    if "NotResource" in stmt:
        return not any(wildcard(r, resource) for r in as_list(stmt["NotResource"]))
    if "Resource" in stmt:
        return any(wildcard(r, resource) for r in as_list(stmt["Resource"]))
    return True  # politique de confiance : pas d'élément Resource


def evaluate(
    stmts: Iterable[dict[str, Any]], action: str, resource: str, ctx: dict[str, str] | None = None
) -> Decision:
    result = Decision.NONE
    for stmt in stmts:
        if not _covers(stmt, action, resource):
            continue
        cond = _condition(stmt.get("Condition"), ctx or {})
        if cond is False:
            continue
        if stmt["Effect"] == "Deny":
            if cond is True:
                return Decision.DENY
        elif cond is True:
            result = Decision.ALLOW
        elif result is Decision.NONE:
            result = Decision.CONDITIONAL
    return result


def names_principal(stmt: dict[str, Any], principal: Principal, account: str) -> str | None:
    """« direct » si l'ARN (ou *) est cité, « account » si la confiance est donnée au compte."""
    if "NotPrincipal" in stmt:
        # Vise tout le monde sauf les identités citées.
        excluded = stmt["NotPrincipal"]
        listed = as_list(excluded.get("AWS")) if isinstance(excluded, dict) else [excluded]
        return None if principal.arn in listed or "*" in listed else "direct"
    block = stmt.get("Principal")
    if block == "*":
        return "direct"
    if not isinstance(block, dict):
        return None
    found = None
    for value in as_list(block.get("AWS")):
        if value in ("*", principal.arn):
            return "direct"
        if value in (account, f"arn:aws:iam::{account}:root"):
            found = "account"
    return found


def _resource_side(
    stmts: list[dict[str, Any]], p: Principal, action: str, resource: str, ctx: dict
) -> tuple[Decision, Decision]:
    """Décision des énoncés qui citent le principal, puis de ceux qui délèguent au compte."""
    direct = [s for s in stmts if names_principal(s, p, p.account) == "direct"]
    account = [s for s in stmts if names_principal(s, p, p.account) == "account"]
    return evaluate(direct, action, resource, ctx), evaluate(account, action, resource, ctx)


def _strongest(*decisions: Decision) -> Decision:
    for wanted in (Decision.DENY, Decision.ALLOW, Decision.CONDITIONAL):
        if wanted in decisions:
            return wanted
    return Decision.NONE


def _weakest(*decisions: Decision) -> Decision:
    for wanted in (Decision.DENY, Decision.NONE, Decision.CONDITIONAL):
        if wanted in decisions:
            return wanted
    return Decision.ALLOW


def authorize(
    inv: Inventory,
    p: Principal,
    action: str,
    resource: str = "*",
    resource_policy: list[dict[str, Any]] | None = None,
    ctx: dict[str, str] | None = None,
    needs_resource_policy: bool = False,
    resource_account: str = "",
) -> Decision:
    """Un principal peut-il faire `action` sur `resource` ?

    `needs_resource_policy` : cas de KMS et de sts:AssumeRole, où la politique de
    la ressource doit autoriser elle aussi (en citant le principal ou le compte).

    `resource_account` : si la ressource est dans un autre compte, AWS exige un
    accord des deux côtés, même quand le principal est cité directement.
    """
    ctx = {
        "aws:PrincipalArn": p.arn,
        "aws:PrincipalAccount": p.account,
        "aws:RequestedRegion": inv.region,
        **(ctx or {}),
    }

    limits = []
    if scps := inv.scps_for(p.account):
        docs = [s for doc in scps for s in statements(doc)]
        has_allow = any(s["Effect"] == "Allow" for s in docs)
        scp = evaluate(docs, action, resource, ctx)
        if scp is Decision.DENY:
            return Decision.DENY
        # Sans énoncé Allow, on suppose que FullAWSAccess reste attachée (cas par défaut).
        limits.append(scp if has_allow else Decision.ALLOW)
    if p.boundary is not None:
        limits.append(evaluate(p.boundary, action, resource, ctx))

    identity = evaluate(p.statements, action, resource, ctx)
    direct, delegated = _resource_side(resource_policy or [], p, action, resource, ctx)
    if Decision.DENY in (identity, direct, delegated, *limits):
        return Decision.DENY

    if resource_account and resource_account != p.account:
        granted = _weakest(identity, _strongest(direct, delegated))
    elif needs_resource_policy:
        granted = _strongest(direct, _weakest(identity, delegated))
    else:
        granted = _strongest(identity, direct)
    return _weakest(granted, *limits)


def is_admin(inv: Inventory, p: Principal) -> bool:
    """Admin = une action et une ressource inventées sont autorisées."""
    return authorize(inv, p, "iam:PathBreakerProbe", "arn:aws:probe:::x") is Decision.ALLOW
