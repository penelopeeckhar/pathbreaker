import dataclasses
import json
from itertools import combinations

import pytest

from pathbreaker.controls import check, prioritise
from pathbreaker.fixes import simulate
from pathbreaker.graph import ADMIN, analyse, build
from pathbreaker.model import Inventory
from pathbreaker.planner import effort_of, min_hitting_set, plan


def techniques(paths):
    return {e.technique for p in paths for e in p.edges}


def test_les_six_chemins_du_lab(vulnerable, cfg):
    paths = analyse(vulnerable, cfg)
    assert len(paths) == 6
    assert {p.target for p in paths} == {ADMIN, "s3:demo-patients-records", "secret:prod/db-master"}


def test_environnement_durci_sans_chemin(hardened, cfg):
    assert analyse(hardened, cfg) == []


def test_machine_mal_reglee_mais_privee_hors_des_chemins(vulnerable, cfg):
    paths = analyse(vulnerable, cfg)
    assert not any("intranet" in n for p in paths for n in p.nodes)
    findings = prioritise(check(vulnerable), paths, plan(vulnerable, cfg).fixes)
    assert {f.priority for f in findings if "intranet" in f.node} == {"P3"}


def test_passrole_seul_ne_suffit_pas(vulnerable, cfg):
    inv = vulnerable.clone()
    role = inv.principal("role:image-resize")
    for stmt in role.statements:
        if "iam:PassRole" in stmt["Action"]:
            stmt["Action"] = ["iam:PassRole"]
    assert "passrole_lambda" not in techniques(analyse(inv, cfg))


def test_kms_bloque_la_lecture_du_bucket(vulnerable, cfg):
    inv = vulnerable.clone()
    role = inv.principal("role:support-ops")
    role.statements = [s for s in role.statements if s["Action"] != "kms:Decrypt"]
    assert not any("role:support-ops" in p.nodes for p in analyse(inv, cfg))


def test_imdsv2_coupe_la_ssrf_mais_pas_l_execution_de_code(vulnerable, cfg):
    inv = vulnerable.clone()
    for w in inv.workloads.values():
        w.imds_v1 = False
    ssrf = [p for p in analyse(inv, cfg) if "ec2:web-front#web" in p.nodes]
    assert ssrf == []
    rce = dataclasses.replace(cfg, assume_rce=True)
    assert [p for p in analyse(inv, rce) if "ec2:web-front#web" in p.nodes]


def test_scp_ferment_l_elevation_de_privileges(vulnerable, cfg):
    from tests.conftest import ROOT

    inv = vulnerable.clone()
    inv.scps = [json.loads(f.read_text("utf-8")) for f in (ROOT / "policies/scp").glob("*.json")]
    paths = analyse(inv, cfg)
    assert "policy_version" not in techniques(paths)
    assert len(paths) == 5  # une SCP réduit le risque, elle ne remplace pas le moindre privilège


def test_inventaire_json_sans_perte(vulnerable, cfg, tmp_path):
    vulnerable.save(tmp_path / "inv.json")
    again = Inventory.load(tmp_path / "inv.json")
    assert again == vulnerable


def test_le_plan_coupe_tout_et_rien_n_est_inutile(vulnerable, cfg):
    result = plan(vulnerable, cfg)
    assert analyse(simulate(vulnerable, result.fixes), cfg) == []
    for fix in result.fixes:
        others = [f for f in result.fixes if f is not fix]
        assert analyse(simulate(vulnerable, others), cfg), f"{fix.title} ne sert à rien"


def test_le_plan_est_optimal(vulnerable, cfg):
    """Preuve par force brute : aucune combinaison moins coûteuse ne coupe tout."""
    result = plan(vulnerable, cfg)
    known = {k: f for p in analyse(vulnerable, cfg) for k, f in p.fixes.items()}
    for size in range(1, len(result.fixes) + 1):
        for combo in combinations(known.values(), size):
            if sum(effort_of(f, cfg) for f in combo) < result.effort:
                assert analyse(simulate(vulnerable, list(combo)), cfg)


def test_acces_metier_jamais_coupe(vulnerable, cfg):
    fixes = plan(vulnerable, cfg).fixes
    keys = {e.key for e in build(simulate(vulnerable, fixes), cfg)}
    assert "role:batch-export -[read_s3]-> s3:demo-patients-records" in keys


def test_risque_residuel_annonce(vulnerable, cfg):
    strict = dataclasses.replace(
        cfg,
        required_access=[
            *cfg.required_access,
            {"from": "entree:cle-divulguee", "to": "user:presta-bi"},
            {"from": "user:presta-bi", "to": "secret:prod/db-master"},
        ],
    )
    assert [p.target for p in plan(vulnerable, strict).remaining] == ["secret:prod/db-master"]


@pytest.mark.parametrize("seed", range(30))
def test_ensemble_intersectant_optimal(seed):
    import random

    rng = random.Random(seed)  # noqa: S311
    items = "abcdefg"
    cost = {i: rng.randint(1, 4) for i in items}
    sets = [frozenset(rng.sample(items, rng.randint(1, 3))) for _ in range(6)]
    found = min_hitting_set(sets, cost)
    assert all(found & s for s in sets)
    best = min(
        sum(cost[i] for i in c)
        for n in range(len(items) + 1)
        for c in combinations(items, n)
        if all(set(c) & s for s in sets)
    )
    assert sum(cost[i] for i in found) == best
