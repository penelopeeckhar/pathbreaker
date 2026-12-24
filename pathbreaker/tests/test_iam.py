"""Logique d'autorisation IAM, règle par règle, puis comparée à un moteur indépendant."""

import json
import random

import pytest
from moto.iam.access_control import IAMPolicy, PermissionResult

from pathbreaker.iam import Decision, authorize, evaluate, is_admin
from pathbreaker.model import Inventory, Principal

ACCOUNT = "111122223333"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/app"
OBJECT = "arn:aws:s3:::data/file"


def allow(action="s3:GetObject", resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action="s3:GetObject", resource="*", **extra):
    return {**allow(action, resource, **extra), "Effect": "Deny"}


def ask(identity, action="s3:GetObject", resource=OBJECT, scps=None, boundary=None, **kw):
    inv = Inventory(ACCOUNT, "eu-west-3", scps=[{"Statement": s} for s in scps or []])
    return authorize(
        inv, Principal(ROLE, "app", "role", identity, boundary=boundary), action, resource, **kw
    )


def test_refus_par_defaut():
    assert ask([]) is Decision.NONE


def test_deny_explicite_gagne_toujours():
    assert ask([deny(), allow()]) is Decision.DENY


def test_action_insensible_a_la_casse_mais_pas_la_ressource():
    assert ask([allow("S3:getobject")]) is Decision.ALLOW
    assert ask([allow(resource="arn:aws:s3:::DATA/*")]) is Decision.NONE


def test_notaction_et_notresource():
    stmt = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
    assert ask([stmt]) is Decision.ALLOW
    assert ask([stmt], "iam:PassRole") is Decision.NONE
    stmt = {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::data/*"}
    assert ask([stmt]) is Decision.NONE


def test_scp_limite_mais_ne_donne_rien():
    full = [allow("*")]
    assert ask([allow()], scps=[full]) is Decision.ALLOW
    assert ask([], scps=[full]) is Decision.NONE
    assert ask([allow()], scps=[full, [deny()]]) is Decision.DENY
    assert ask([allow()], scps=[[allow("ec2:*")]]) is Decision.NONE


def test_boundary_est_un_plafond():
    assert ask([allow("*")], boundary=[allow("s3:*")]) is Decision.ALLOW
    assert ask([allow("*")], "iam:PassRole", boundary=[allow("s3:*")]) is Decision.NONE


def test_condition_inconnue_garde_le_chemin():
    cond = {"StringEquals": {"aws:SourceVpc": "vpc-1"}}
    assert ask([allow(Condition=cond)]) is Decision.CONDITIONAL
    assert ask([allow(), deny(Condition=cond)]) is Decision.ALLOW


def test_condition_connue_est_evaluee():
    cond = {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/terraform-prod"}}
    assert ask([allow(), deny(Condition=cond)]) is Decision.DENY
    cond = {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/autre"}}
    assert ask([allow(Condition=cond)]) is Decision.NONE


def test_politique_de_ressource_suffit_dans_le_meme_compte():
    named = [allow(Principal={"AWS": ROLE})]
    root = [allow(Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})]
    assert ask([], resource_policy=named) is Decision.ALLOW
    assert ask([], resource_policy=root) is Decision.NONE


def test_kms_et_assumerole_exigent_les_deux_cotes():
    root = [allow("kms:*", Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})]
    other = [allow("kms:*", Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:role/autre"})]
    kw = {"action": "kms:Decrypt", "needs_resource_policy": True}
    assert ask([allow("kms:*")], resource_policy=root, **kw) is Decision.ALLOW
    assert ask([], resource_policy=root, **kw) is Decision.NONE
    assert ask([allow("kms:*")], resource_policy=other, **kw) is Decision.NONE


def test_admin():
    inv = Inventory(ACCOUNT, "eu-west-3")
    assert is_admin(inv, Principal(ROLE, "app", "role", [allow("*")]))
    assert not is_admin(inv, Principal(ROLE, "app", "role", [allow("s3:*")]))


@pytest.mark.parametrize("seed", range(20))
def test_differentiel_contre_moto(seed):
    """400 politiques aléatoires : même verdict que le moteur IAM de moto, écrit par d'autres."""
    rng = random.Random(seed)  # noqa: S311
    actions = ["s3:GetObject", "s3:PutObject", "iam:PassRole", "s3:*", "iam:*", "*", "s3:Get*"]
    resources = ["*", "arn:aws:s3:::data/*", "arn:aws:s3:::data/file", "arn:aws:s3:::x/*"]
    for _ in range(20):
        stmts = []
        for _ in range(rng.randint(1, 5)):
            verb = rng.choice(["Action", "Action", "NotAction"])
            stmts.append(
                {
                    "Effect": rng.choice(["Allow", "Allow", "Deny"]),
                    verb: rng.sample(actions, rng.randint(1, 2)),
                    "Resource": rng.sample(resources, rng.randint(1, 2)),
                }
            )
        action, resource = (
            rng.choice(actions[:3]),
            rng.choice([*resources[2:3], "arn:aws:s3:::x/f"]),
        )
        ours = evaluate(stmts, action, resource)
        theirs = IAMPolicy(json.dumps({"Statement": stmts})).is_action_permitted(action, resource)
        expected = {
            PermissionResult.PERMITTED: Decision.ALLOW,
            PermissionResult.DENIED: Decision.DENY,
            PermissionResult.NEUTRAL: Decision.NONE,
        }[theirs]
        assert ours is expected, (stmts, action, resource)
