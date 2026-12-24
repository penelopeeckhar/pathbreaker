"""Contrôles de configuration (CSPM) et priorisation par le contexte.

Un CSPM classique s'arrête à la liste des constats. Ici chaque constat est
rapproché du graphe : il est sur un chemin d'attaque, ou il ne l'est pas.
Les références de type « EC2.8 » sont celles d'AWS Security Hub. Les contrôles
« PB.x » sont propres à PathBreaker.
"""

from __future__ import annotations

from dataclasses import dataclass

from .fixes import GITHUB, Fix
from .graph import ADMIN_PORTS, WORLD, Path
from .iam import as_list, evaluate, is_admin
from .model import Inventory

SEVERITY = ("critique", "élevée", "moyenne", "faible")


@dataclass
class Finding:
    ref: str
    node: str
    title: str
    severity: str
    csf: str  # sous-catégorie NIST CSF 2.0
    fix_kind: str = ""
    priority: str = "P3"


def check(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []

    def add(ref: str, node: str, title: str, sev: str, csf: str, fix_kind: str = "") -> None:
        out.append(Finding(ref, node, title, sev, csf, fix_kind))

    for w in inv.workloads.values():
        if w.kind == "ec2":
            if w.imds_v1:
                add(
                    "EC2.8", w.node, "IMDSv1 encore accepté", "élevée", "PR.PS-01", "require_imdsv2"
                )
            for gid in w.security_groups:
                for rule in inv.security_groups[gid].ingress:
                    hit = rule["proto"] == "-1" or any(
                        rule["from"] <= p <= rule["to"] for p in ADMIN_PORTS
                    )
                    if rule["cidr"] in WORLD and hit:
                        add("EC2.53", w.node, "Port d'administration ouvert au monde", "élevée", "PR.IR-01", "close_port")  # fmt: skip
        elif w.url_auth == "NONE":
            add("PB.1", w.node, "URL de fonction sans authentification", "élevée", "PR.AA-03", "protect_function_url")  # fmt: skip

    for p in inv.principals.values():
        if is_admin(inv, p):
            add("IAM.1", p.node, "Droits administrateur complets (*:*)", "critique", "PR.AA-05", "remove_admin")  # fmt: skip
        actions = [
            a for s in p.statements if s["Effect"] == "Allow" for a in as_list(s.get("Action"))
        ]
        if any(a.endswith(":*") for a in actions):
            add("IAM.21", p.node, "Actions génériques sur un service entier", "moyenne", "PR.AA-05")
        for s in p.statements:
            passes = any(a.lower() == "iam:passrole" for a in as_list(s.get("Action")))
            if s["Effect"] == "Allow" and passes and "*" in as_list(s.get("Resource")):
                add("PB.2", p.node, "iam:PassRole autorisé sur tous les rôles", "élevée", "PR.AA-05", "deny_action")  # fmt: skip
        if any(k["active"] for k in p.access_keys):
            add("PB.3", p.node, "Clé d'accès longue durée active", "moyenne", "PR.AA-01", "disable_key")  # fmt: skip
        ctx = {
            f"{GITHUB}:sub": "repo:attaquant/depot-pirate:ref:refs/heads/main",
            f"{GITHUB}:aud": "sts.amazonaws.com",
        }
        web = [s for s in p.trust if GITHUB in str(s.get("Principal"))]
        if evaluate(web, "sts:AssumeRoleWithWebIdentity", "*", ctx).granted:
            add("PB.4", p.node, "Fédération GitHub ouverte à tous les dépôts", "critique", "PR.AA-03", "restrict_oidc")  # fmt: skip

    for d in inv.data.values():
        if d.kind == "s3":
            if not d.public_blocked:
                add("S3.8", d.node, "Blocage de l'accès public absent", "élevée", "PR.DS-01", "block_public_bucket")  # fmt: skip
            if not d.tls_only:
                add("S3.5", d.node, "Requêtes sans TLS acceptées", "moyenne", "PR.DS-02")
            if d.public_acl:
                add("PB.5", d.node, "ACL de bucket ouverte au public", "élevée", "PR.AA-05")
            if not d.kms_key:
                add("S3.17", d.node, "Pas de chiffrement par clé KMS", "faible", "PR.DS-01")
        elif d.kind == "rds":
            if d.public_endpoint:
                add("RDS.2", d.node, "Base accessible depuis Internet", "critique", "PR.IR-01", "close_port")  # fmt: skip
            if not d.encrypted:
                add("RDS.3", d.node, "Base non chiffrée au repos", "moyenne", "PR.DS-01")
        elif d.kind == "secret" and not d.rotation:
            add("SecretsManager.1", d.node, "Rotation du secret inactive", "moyenne", "PR.AA-01")

    for k in inv.keys.values():
        if not k.rotation:
            add("KMS.4", f"kms:{k.name}", "Rotation de la clé KMS inactive", "moyenne", "PR.DS-01")  # fmt: skip

    if not any(t.multi_region and t.logging for t in inv.trails):
        add("CloudTrail.1", "compte", "Aucun CloudTrail multi-région actif", "élevée", "PR.PS-04")
    for t in inv.trails:
        if not t.kms:
            add("CloudTrail.2", f"trail:{t.name}", "Journaux non chiffrés par KMS", "moyenne", "PR.DS-01")  # fmt: skip
        if not t.log_validation:
            add("CloudTrail.4", f"trail:{t.name}", "Intégrité des journaux non vérifiée", "faible", "PR.PS-04")  # fmt: skip
    return out


def prioritise(findings: list[Finding], paths: list[Path], fixes: list[Fix]) -> list[Finding]:
    """P1 : fait partie du plan minimal. P2 : sur un chemin d'attaque. P3 : hygiène."""
    on_path = {n.split("#")[0] for p in paths for n in p.nodes}
    chosen = {(f.kind, f.target) for f in fixes}
    for f in findings:
        if (f.fix_kind, f.node) in chosen:
            f.priority = "P1"
        elif f.node in on_path and f.fix_kind:
            f.priority = "P2"
        else:
            f.priority = "P3"
    return sorted(findings, key=lambda f: (f.priority, SEVERITY.index(f.severity), f.ref, f.node))
