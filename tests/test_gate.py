import shutil
import subprocess
import sys

from pathbreaker import gate, report
from pathbreaker.controls import check, prioritise
from pathbreaker.graph import analyse
from pathbreaker.planner import plan
from pathbreaker.sigma import load_rules
from tests.conftest import ROOT


def reopen_oidc(inv):
    """La modification dangereuse type : une condition OIDC élargie « pour tester »."""
    head = inv.clone()
    trust = head.principal("role:ci-deploy").trust
    trust[0]["Condition"] = {
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:*"},
    }
    return head


def test_dette_existante_non_bloquante(vulnerable, cfg):
    verdict = gate.compare(vulnerable, vulnerable, cfg)
    assert verdict.passed
    assert verdict.kept == 6


def test_nouveau_chemin_bloque(hardened, cfg):
    verdict = gate.compare(hardened, reopen_oidc(hardened), cfg)
    assert not verdict.passed
    assert len(verdict.new) == 1
    text = gate.markdown(verdict)
    assert "bloquée" in text
    assert "Limiter ci-deploy" in text


def test_amelioration_acceptee(vulnerable, hardened, cfg):
    verdict = gate.compare(vulnerable, hardened, cfg)
    assert verdict.passed
    assert len(verdict.closed) == 6


def test_sarif_pointe_la_bonne_ligne(hardened, cfg):
    verdict = gate.compare(hardened, reopen_oidc(hardened), cfg)
    result = gate.sarif(verdict, ROOT / "infra")["runs"][0]["results"][0]
    place = result["locations"][0]["physicalLocation"]
    file = ROOT / place["artifactLocation"]["uri"]
    line = file.read_text("utf-8").splitlines()[place["region"]["startLine"] - 1]
    assert '"ci-deploy"' in line


def test_sarif_vise_la_ligne_modifiee(hardened, cfg, tmp_path):
    """Sinon GitHub n'affiche pas l'alerte dans la pull request."""
    base, head = tmp_path / "base", tmp_path / "head"
    for folder in (base, head):
        shutil.copytree(ROOT / "infra/modules", folder / "modules")
        (folder / "hardened").mkdir()
    # Contenu écrit ici, et non lu dans infra/ : une pull request peut l'avoir modifié.
    code = 'module "platform" {\n  contractor_access_key = false\n  github_subjects = ["%s"]\n}\n'
    (base / "hardened/main.tf").write_text(code % "repo:demo-sante/infra:ref:x", "utf-8")
    file = head / "hardened/main.tf"
    file.write_text(code % "repo:*", "utf-8")

    verdict = gate.compare(hardened, reopen_oidc(hardened), cfg)
    result = gate.sarif(verdict, head, base)["runs"][0]["results"][0]
    place = result["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == file.as_posix()
    line = file.read_text("utf-8").splitlines()[place["region"]["startLine"] - 1]
    assert "github_subjects" in line
    related = result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert related.endswith("iam.tf")


def test_commande_gate_code_de_sortie(hardened, tmp_path):
    hardened.save(tmp_path / "base.json")
    reopen_oidc(hardened).save(tmp_path / "head.json")

    def run(head):
        args = [
            sys.executable,
            "-m",
            "pathbreaker",
            "gate",
            tmp_path / "base.json",
            tmp_path / head,
        ]
        return subprocess.run(args, capture_output=True, cwd=ROOT).returncode

    assert run("base.json") == 0
    assert run("head.json") == 1


def test_rapport_echappe_le_html(vulnerable, cfg):
    inv = vulnerable.clone()
    for store in inv.data.values():
        if store.sensitive:
            store.name = "<script>alert(1)</script>"
    paths, result = analyse(inv, cfg), plan(inv, cfg)
    findings = prioritise(check(inv), paths, result.fixes)
    page = report.html(inv, paths, result, findings, load_rules(ROOT / "detections"))
    assert "<script>" not in page


def test_modification_refusee_sans_confirmation_du_compte(twin):
    twin.reset()
    args = [
        sys.executable, "-m", "pathbreaker", "remediate", "--apply", "--endpoint", twin.endpoint,
    ]  # fmt: skip
    done = subprocess.run(args, capture_output=True, cwd=ROOT, text=True, encoding="utf-8")
    assert done.returncode == 2
    assert "--confirm-account" in done.stdout
