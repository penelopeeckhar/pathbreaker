"""Règles Sigma sur de vrais événements CloudTrail (voir tests/data/README.md)."""

import json

from pathbreaker.sigma import load_rules
from tests.conftest import ROOT

EVENTS = json.loads((ROOT / "tests/data/cloudtrail_invictus.json").read_text("utf-8"))
RULES = {r.file[:2]: r for r in load_rules(ROOT / "detections")}


def hits(rule):
    return [e for e in EVENTS if RULES[rule].matches(e)]


def test_vol_d_identifiants_reel_detecte():
    assert {e["eventName"] for e in hits("01")} == {"GetCallerIdentity", "DescribeInstances"}
    assert hits("01") == hits("09")


def test_agent_ssm_legitime_ignore():
    agent = [e for e in EVENTS if "amazon-ssm-agent/" in e["userAgent"]]
    assert len(agent) == 21
    assert not [e for e in agent if any(r.matches(e) for r in RULES.values())]


def test_journalisation_et_partage_detectes():
    assert {e["eventName"] for e in hits("10")} == {"StopLogging", "PutEventSelectors"}
    assert hits("11")


def test_appels_de_lecture_courants_ignores():
    noisy = {e["eventName"] for r in RULES for e in hits(r)}
    assert not {n for n in noisy if n.startswith(("List", "Describe"))} - {"DescribeInstances"}
