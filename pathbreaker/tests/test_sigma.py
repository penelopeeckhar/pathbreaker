import copy

import pytest
import yaml

from pathbreaker.sigma import _condition, _match, load_rules
from tests.conftest import ROOT

FILES = sorted((ROOT / "detections").glob("*.yml"))
RULES = load_rules(ROOT / "detections")


def event(source, name, who, ip="10.0.1.5", agent="Boto3", **params):
    return {
        "eventSource": f"{source}.amazonaws.com",
        "eventName": name,
        "sourceIPAddress": ip,
        "userAgent": agent,
        "userIdentity": who,
        "requestParameters": params,
    }


def role(name, session):
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::1:assumed-role/{name}/{session}",
        "sessionContext": {"sessionIssuer": {"userName": name}},
    }


LAMBDA = "Boto3 exec-env/AWS_Lambda_python3.13"
CI = {
    "type": "WebIdentityUser",
    "userName": "repo:demo-sante/infra:environment:production",
    "identityProvider": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com",
}
BUCKET = "demo-patients-records"

NORMAL = {
    "serveur web": event("s3", "GetObject", role("web-front", "i-0abc"), bucketName="demo-site-assets"),
    "instance via un service": event("s3", "GetObject", role("web-front", "i-0abc"), ip="ssm.amazonaws.com", bucketName="x"),
    "fonction image": event("s3", "PutObject", role("image-resize", "image-resize"), ip="13.38.1.1", agent=LAMBDA),
    "export nocturne": event("s3", "GetObject", role("batch-export", "batch-export"), ip="13.38.1.1", agent=LAMBDA, bucketName=BUCKET),
    "CI légitime": event("sts", "AssumeRoleWithWebIdentity", CI, ip="20.1.1.1"),
    "CI déploie": event("lambda", "UpdateFunctionCode20150331v2", role("ci-deploy", "GitHubActions"), ip="20.1.1.1"),
    "terraform": event("iam", "PutRolePolicy", role("terraform-prod", "run"), ip="20.1.1.1", agent="APN/1.0 HashiCorp/1.0 Terraform/1.14"),
    "application lit son secret": event("secretsmanager", "GetSecretValue", role("batch-export", "batch-export"), agent=LAMBDA),
    "auditeur": event("iam", "ListUsers", role("audit", "abir"), ip="198.51.100.4"),
}  # fmt: skip


@pytest.mark.parametrize("name", NORMAL)
def test_aucune_alerte_sur_le_trafic_normal(name):
    assert [r.title for r in RULES if r.matches(NORMAL[name])] == []


@pytest.mark.parametrize(
    "name", ["AttachRolePolicy", "PutUserPolicy", "UpdateAssumeRolePolicy", "CreateAccessKey"]
)
def test_elevations_non_rejouees_dans_le_lab(name):
    hits = [r.file for r in RULES if r.matches(event("iam", name, role("x", "y")))]
    assert hits == ["05_elevation_iam.yml"]


def test_agent_terraform_imite_ne_suffit_pas():
    faux = event("iam", "PutRolePolicy", role("web-front", "x"), agent="Terraform/1.14")
    assert any(r.file.startswith("05") for r in RULES if r.matches(faux))


@pytest.mark.parametrize("file", FILES, ids=lambda f: f.name)
def test_regle_conforme_au_format_sigma(file):
    sigma = pytest.importorskip("sigma.collection")
    raw = copy.deepcopy(yaml.safe_load(file.read_text("utf-8")))
    rule = sigma.SigmaCollection.from_dicts([raw]).rules[0]
    assert rule.errors == []


def test_priorite_des_operateurs():
    r = {"a": True, "b": False, "c": False}
    assert _condition("a or b and c", r)
    assert not _condition("(a or b) and c", r)
    assert _condition("a and not b and not c", r)
    with pytest.raises(ValueError, match="mal formée"):
        _condition("a b", r)


def test_modificateurs():
    assert _match("10.1.2.3", "10.0.0.0/8", "cidr")
    assert not _match("ec2.amazonaws.com", "10.0.0.0/8", "cidr")
    assert _match("CreateUser", "create*", "")
    with pytest.raises(ValueError, match="non géré"):
        _match("a", "b", "base64")
