"""Complète trois points que le contrôle d'accès IAM de moto ne gère pas.

Sans cela, moto refuse des appels que le vrai AWS autorise, et une attaque
« bloquée » ne prouverait rien :

1. pour IAM et Lambda, il juge l'action sur « * » au lieu de l'ARN visé ;
2. dans une politique de confiance, il ne comprend pas la délégation au compte
   (arn:aws:iam::<compte>:root) ;
3. il n'y reconnaît pas non plus un rôle déjà pris, dont l'ARN de session diffère
   de l'ARN du rôle.

La décision Allow / Deny reste celle du moteur de moto, indépendant du nôtre.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from moto.awslambda.responses import LambdaResponse
from moto.iam.access_control import IAMPolicyStatement
from moto.iam.responses import IamResponse

_original_iam_resource = IamResponse._determine_resource
_original_principal = IAMPolicyStatement._check_principal


def _iam_resource(self: Any) -> str:
    if arn := self._get_param("PolicyArn"):
        return arn
    return _original_iam_resource(self)


def _lambda_resource(self: Any) -> str:
    prefix = f"arn:aws:lambda:{self.region}:{self.current_account}:function:"
    if found := re.search(r"/functions/([^/?]+)", unquote(self.path)):
        name = found.group(1)
        return name if name.startswith("arn:") else prefix + name
    if self.method == "POST" and self.body:
        return prefix + str(self.json_body.get("FunctionName", "*"))
    return "*"


def _check_principal(self: Any, principal: str) -> bool:
    if _original_principal(self, principal):
        return True
    account = principal.split(":")[4]
    accepted = {account, f"arn:aws:iam::{account}:root"}
    if session := re.fullmatch(r"arn:aws:sts::\d+:assumed-role/([^/]+)/.+", principal):
        accepted.add(f"arn:aws:iam::{account}:role/{session.group(1)}")
    block = self._statement.get("Principal")
    named = block.get("AWS") if isinstance(block, dict) else None
    return bool(accepted & set(named if isinstance(named, list) else [named]))


def install() -> None:
    IamResponse._determine_resource = _iam_resource  # type: ignore[method-assign]
    LambdaResponse._determine_resource = _lambda_resource  # type: ignore[attr-defined]
    IAMPolicyStatement._check_principal = _check_principal  # type: ignore[method-assign]
