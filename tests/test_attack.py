"""Bout en bout sur le jumeau : attaquer, détecter, corriger, réattaquer, annuler."""

import pytest

from pathbreaker.collect import Collector
from pathbreaker.fixes import Fix, Remediator
from pathbreaker.graph import analyse
from pathbreaker.lab.replay import replay_all
from pathbreaker.planner import plan
from pathbreaker.sigma import load_rules
from tests.conftest import ROOT


@pytest.fixture(scope="module")
def rules():
    return load_rules(ROOT / "detections")


@pytest.fixture(scope="module")
def replays(twin, vulnerable, cfg):
    paths = analyse(vulnerable, cfg)

    def fixed():
        twin.reset()
        inv = Collector(twin.session(), twin.endpoint).collect()
        tool = Remediator(twin.session(), inv, twin.endpoint)
        for fix in plan(inv, cfg).fixes:
            tool.apply(fix)

    return replay_all(twin, cfg, paths, twin.reset), replay_all(twin, cfg, paths, fixed)


def test_toutes_les_attaques_reussissent_avant(replays):
    assert [str(r.path) for r in replays[0] if not r.reached] == []


def test_aucune_attaque_ne_reussit_apres(replays):
    assert [str(r.path) for r in replays[1] if r.reached] == []


def test_un_refus_vient_bien_de_l_api(replays):
    assert any(r.steps[-1].proof == "api" for r in replays[1])


def test_chaque_attaque_declenche_une_alerte(replays, rules):
    for r in replays[0]:
        events = [e for s in r.steps for e in s.events]
        assert any(rule.matches(e) for rule in rules for e in events), str(r.path)


def test_couverture_annoncee_verifiee(replays, rules):
    """Une règle ne déclare couvrir une technique rejouée que si elle s'est déclenchée dessus."""
    seen = {}
    for r in replays[0]:
        for s in r.steps:
            hits = {rule.file for rule in rules if any(rule.matches(e) for e in s.events)}
            seen.setdefault(s.edge.technique, set()).update(hits)
    for rule in rules:
        for technique in set(rule.techniques) & set(seen):
            assert rule.file in seen[technique], f"{rule.file} / {technique}"


def _state(twin):
    inv = Collector(twin.session(), twin.endpoint).collect()
    return {
        "principals": {
            p.name: (p.statements, p.trust, p.access_keys) for p in inv.principals.values()
        },
        "workloads": {w.name: (w.imds_v1, w.url_auth) for w in inv.workloads.values()},
        "groups": {g.id: sorted(map(str, g.ingress)) for g in inv.security_groups.values()},
    }


def test_chaque_correction_s_applique_et_s_annule(twin, cfg):
    twin.reset()
    inv = Collector(twin.session(), twin.endpoint).collect()
    every = {k: f for p in analyse(inv, cfg) for k, f in p.fixes.items()}
    tool = Remediator(twin.session(), inv, twin.endpoint)
    before = _state(twin)
    assert {f.kind for f in every.values()} >= {
        "deny_action", "disable_key", "restrict_oidc", "require_imdsv2",
        "close_port", "protect_function_url",
    }  # fmt: skip
    for fix in every.values():
        record = tool.apply(fix)
        assert _state(twin) != before, fix.title
        tool.rollback(record)
        assert _state(twin) == before, fix.title


def test_droits_admin_jamais_retires_automatiquement(twin, vulnerable):
    tool = Remediator(twin.session(), vulnerable, twin.endpoint)
    with pytest.raises(ValueError, match="à la main"):
        tool.apply(Fix("remove_admin", "role:x", "x"))
