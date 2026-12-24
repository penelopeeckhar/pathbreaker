"""Rapport HTML autonome : un seul fichier, sans dépendance externe."""

from __future__ import annotations

from collections import Counter, defaultdict
from html import escape as h
from typing import TYPE_CHECKING

from .controls import Finding
from .fixes import Fix, terraform
from .graph import LABELS, Edge, Path
from .model import Inventory
from .planner import Plan
from .sigma import Rule

if TYPE_CHECKING:
    from .lab.replay import Replay

KINDS = {
    "entree": "point d'entrée",
    "ec2": "machine EC2",
    "lambda": "fonction Lambda",
    "role": "rôle IAM",
    "user": "utilisateur IAM",
    "s3": "bucket S3",
    "secret": "secret",
    "dynamodb": "table DynamoDB",
    "rds": "base RDS",
    "cible": "compte entier",
}

CSS = """
:root{--bg:#f6f7f4;--card:#fff;--ink:#16211c;--soft:#5b6a62;--line:#d8ded9;--bad:#b3261e;
--badbg:#fbeae8;--ok:#1b6b45;--okbg:#e5f2ea;--accent:#0f4c5c;--mono:ui-monospace,Consolas,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#101614;--card:#18211d;--ink:#e6ece8;--soft:#9dada4;
--line:#2d3a34;--bad:#ff8a80;--badbg:#3a1f1d;--ok:#7fd1a5;--okbg:#17342a;--accent:#7cc4d4}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.55 system-ui,"Segoe UI",sans-serif}main{max-width:1160px;margin:auto;padding:40px 24px 80px}
h1{font-size:34px;line-height:1.15;margin:0 0 8px;letter-spacing:-.02em;max-width:22em}
h2{font-size:22px;margin:56px 0 6px;letter-spacing:-.01em}p{max-width:70ch}.soft{color:var(--soft)}
.flow{display:grid;grid-template-columns:repeat(4,1fr);margin:32px 0 0;border:1px solid var(--line);
background:var(--card);border-radius:10px}.flow div{padding:20px 22px;border-left:1px solid var(--line)}
.flow div:first-child{border:0}.flow b{display:block;font-size:42px;line-height:1;font-weight:650;
font-variant-numeric:tabular-nums}.flow span{color:var(--soft);font-size:14px}
.flow .z b{color:var(--ok)}.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);
border-radius:10px;margin-top:16px}svg{display:block;min-width:960px;width:100%;height:auto}
svg text{fill:var(--ink);font:600 13px system-ui,"Segoe UI",sans-serif}
svg .k{fill:var(--soft);font-weight:400;font-size:11.5px}
svg .n{fill:var(--card);stroke:var(--line);stroke-width:1.5}svg .n.e{stroke:var(--accent)}
svg .n.t{stroke:var(--bad);fill:var(--badbg)}svg .l{fill:none;stroke:var(--soft);stroke-width:1.6;opacity:.65}
svg .l.c{stroke:var(--bad);stroke-width:2.2;stroke-dasharray:6 5;opacity:1}
svg .b{fill:var(--bad)}svg .bt{fill:var(--card);font-size:12px;text-anchor:middle}
table{width:100%;border-collapse:collapse;font-size:14.5px}th{text-align:left;color:var(--soft);
font-weight:500}th,td{padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}.tag{display:inline-block;padding:1px 8px;border-radius:5px;
font-size:12.5px;font-weight:600;white-space:nowrap}.bad{background:var(--badbg);color:var(--bad)}
.good{background:var(--okbg);color:var(--ok)}.neutral{border:1px solid var(--line);color:var(--soft)}
pre{margin:8px 0 0;padding:10px 12px;background:var(--bg);border-radius:6px;font:12.5px/1.5 var(--mono);
white-space:pre-wrap;overflow-wrap:anywhere}code{font:13px var(--mono)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-top:10px;padding:14px 18px}
summary{cursor:pointer;font-weight:600}ol{padding-left:22px}li{margin:6px 0}
@media(max-width:720px){.flow{grid-template-columns:1fr 1fr}.flow div:nth-child(3){border-left:0}
.flow div:nth-child(n+3){border-top:1px solid var(--line)}h1{font-size:27px}}
"""


def _split(node: str) -> tuple[str, str]:
    kind, name = node.split(":", 1)
    base, _, mode = name.partition("#")
    label = {"web": " (service web)", "shell": " (accès système)"}.get(mode, "")
    plain, _, scope = base.partition("@")
    where = f", compte {scope}" if scope else ""
    return LABELS.get(f"{kind}:{plain}", plain), KINDS[kind] + label + where


def graph_svg(paths: list[Path], fixes: list[Fix]) -> str:
    """Dessin en colonnes : la distance maximale à l'entrée donne la colonne."""
    column: dict[str, int] = defaultdict(int)
    edges: dict[str, Edge] = {}
    for p in paths:
        for i, node in enumerate(p.nodes):
            column[node] = max(column[node], i)
        edges.update({e.key: e for e in p.edges})
    if not edges:
        return "<p style='padding:18px'>Aucun chemin d'attaque.</p>"
    last = max(column.values())
    for p in paths:  # les cibles sont toutes alignées à droite
        column[p.target] = last
    number = {f.key: i for i, f in enumerate(fixes, 1)}
    columns: dict[int, list[str]] = defaultdict(list)
    for node, c in column.items():
        columns[c].append(node)

    w, hgt, gap, top = 178, 50, 84, 26
    height = max(len(c) for c in columns.values()) * gap + top
    step = (1130 - w - 20) / max(last, 1)
    pos: dict[str, tuple[float, float]] = {}
    for c in range(last + 1):

        def pull(node: str, c: int = c) -> float:
            ys = [pos[e.src][1] for e in edges.values() if e.dst == node and e.src in pos]
            return sum(ys) / len(ys) if ys else columns[c].index(node) * gap

        nodes = sorted(columns[c], key=pull)
        offset = (height - len(nodes) * gap) / 2 + (gap - hgt) / 2
        for i, node in enumerate(nodes):
            pos[node] = (10 + c * step, offset + i * gap)

    lines, badges, boxes = [], [], []
    for e in edges.values():
        (x1, y1), (x2, y2) = pos[e.src], pos[e.dst]
        x1, y1, y2 = x1 + w, y1 + hgt / 2, y2 + hgt / 2
        mid = (x1 + x2) / 2
        cut = next((number[f.key] for f in e.fixes if f.key in number), None)
        lines.append(
            f'<path class="l{" c" if cut else ""}" d="M{x1:.0f},{y1:.0f} C{mid:.0f},{y1:.0f} '
            f'{mid:.0f},{y2:.0f} {x2:.0f},{y2:.0f}"><title>{h(e.label)} ({e.mitre})</title></path>'
        )
        if cut:
            my = (y1 + y2) / 2
            badges.append(
                f'<circle class="b" cx="{mid:.0f}" cy="{my:.0f}" r="11"/>'
                f'<text class="bt" x="{mid:.0f}" y="{my + 4:.0f}">{cut}</text>'
            )
    for node, (x, y) in pos.items():
        name, kind = _split(node)
        cls = "e" if node.startswith("entree") else "t" if column[node] == last else ""
        shown = name if len(name) <= 25 else name[:24] + "…"
        boxes.append(
            f'<g><title>{h(name)}</title><rect class="n {cls}" x="{x:.0f}" y="{y:.0f}" width="{w}" '
            f'height="{hgt}" rx="7"/><text x="{x + 11:.0f}" y="{y + 21:.0f}">{h(shown)}</text>'
            f'<text class="k" x="{x + 11:.0f}" y="{y + 38:.0f}">{h(kind)}</text></g>'
        )
    return (
        f'<svg viewBox="0 0 1130 {height:.0f}" role="img" aria-label="Graphe des chemins d\'attaque">'
        + "".join(lines + boxes + badges)
        + "</svg>"
    )


def _fix_rows(plan: Plan) -> str:
    rows = []
    for i, (fix, left) in enumerate(zip(plan.fixes, plan.curve, strict=True), 1):
        rows.append(
            f"<tr><td><b>{i}</b></td><td>{h(fix.title)}<pre>{h(terraform(fix))}</pre></td>"
            f"<td>{left}</td></tr>"
        )
    return "".join(rows)


def _findings(findings: list[Finding]) -> str:
    cls = {"P1": "bad", "P2": "bad", "P3": "neutral"}
    return "".join(
        f"<tr><td><span class='tag {cls[f.priority]}'>{f.priority}</span></td><td>{h(f.title)}</td>"
        f"<td><code>{h(f.node)}</code></td><td>{f.severity}</td><td>{f.ref}</td><td>{f.csf}</td></tr>"
        for f in findings
    )


def _replays(before: list[Replay], after: list[Replay], rules: list[Rule]) -> str:
    out = []
    for one, two in zip(before, after, strict=True):
        items = []
        for s in one.steps:
            seen = [r for r in rules if any(r.matches(e) for e in s.events)]
            alerts = " ".join(f"<span class='tag good'>{h(r.title)}</span>" for r in seen)
            items.append(
                f"<li>{h(s.edge.label)} <code>{s.edge.mitre}</code><br>"
                f"<span class='soft'>{h(s.detail)} (preuve : {s.proof})</span> {alerts}</li>"
            )
        stop = two.steps[-1]
        tags = (
            f"<span class='tag {'bad' if one.reached else 'good'}'>avant : "
            f"{'réussie' if one.reached else 'bloquée'}</span> "
            f"<span class='tag {'bad' if two.reached else 'good'}'>après : "
            f"{'réussie' if two.reached else 'bloquée'}</span>"
        )
        out.append(
            f"<details><summary>{h(str(one.path))} {tags}</summary><ol>{''.join(items)}</ol>"
            f"<p><b>Après correction :</b> arrêt à l'étape {len(two.steps)}, "
            f"« {h(stop.edge.label)} ». {h(stop.detail)} (preuve : {stop.proof}).</p></details>"
        )
    return "".join(out)


def html(
    inv: Inventory,
    paths: list[Path],
    plan: Plan,
    findings: list[Finding],
    rules: list[Rule],
    replays: tuple[list[Replay], list[Replay]] | None = None,
) -> str:
    count = Counter(f.priority for f in findings)
    covered = {t for r in rules for t in r.techniques}
    seen = sum(any(e.technique in covered for e in p.edges) for p in paths)
    n, k = len(paths), len(plan.fixes)
    title = (
        f"{k} corrections suffisent à couper {n - len(plan.remaining)} chemins d'attaque"
        if paths
        else "Aucun chemin d'attaque vers les données sensibles"
    )
    replay = ""
    if replays:
        ok = sum(r.reached for r in replays[0])
        ko = sum(r.reached for r in replays[1])
        replay = (
            f"<h2>Rejeu des attaques</h2><p>{ok} attaques sur {n} réussissent avant correction, "
            f"{ko} après. « Preuve : api » signifie que l'appel a été jugé par le contrôle IAM du "
            "simulateur. « Preuve : modèle » signifie que l'étape n'est pas simulable et qu'elle "
            f"est évaluée sur la configuration en direct.</p>{_replays(*replays, rules)}"
        )
    where = (
        "Comptes " + ", ".join(f"{h(s)} ({a})" for s, a in inv.accounts.items())
        if inv.accounts
        else f"Compte {inv.account}"
    )
    left = "".join(f"<li>{h(str(p))}</li>" for p in plan.remaining)
    residual = (
        f"<h2>Risque résiduel</h2><p>Ces chemins ne passent que par des accès métier requis. "
        f"Ils se surveillent, ils ne se coupent pas.</p><ul>{left}</ul>"
        if left
        else ""
    )
    return f"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Rapport PathBreaker</title>
<style>{CSS}</style></head><body><main>
<h1>{h(title)}</h1>
<p class="soft">{where}, région {inv.region}. {len(inv.principals)} identités,
{len(inv.workloads)} charges de calcul, {len(inv.data)} magasins de données analysés.</p>
<div class="flow"><div><b>{len(findings)}</b><span>constats de configuration</span></div>
<div><b>{n}</b><span>chemins d'attaque réels</span></div>
<div><b>{k}</b><span>corrections prioritaires</span></div>
<div class="z"><b>{len(plan.remaining)}</b><span>chemins restants ensuite</span></div></div>
<h2>Par où passe l'attaquant</h2>
<p>De gauche à droite : l'entrée, les rebonds, la donnée visée. Les pointillés rouges sont les
liaisons à couper, avec le numéro de la correction. Survoler une liaison donne la technique.</p>
<div class="scroll">{graph_svg(paths, plan.fixes)}</div>
<h2>Plan de correction</h2>
<p>Ensemble d'effort minimal, vérifié en réévaluant tout le compte après chaque étape.
Il est classé par nombre de chemins coupés rapporté à l'effort.</p>
<div class="scroll"><table><tr><th>N°</th><th>Correction</th><th>Chemins restants</th></tr>
{_fix_rows(plan)}</table></div>{residual}
{replay}
<h2>Constats de configuration, remis en contexte</h2>
<p>{count["P1"]} constats font partie du plan (P1), {count["P2"]} sont sur un chemin d'attaque (P2),
{count["P3"]} relèvent de l'hygiène (P3). {seen} chemins sur {n} traversent au moins une étape
couverte par une règle Sigma. Références : contrôles AWS Security Hub et NIST CSF 2.0.</p>
<div class="scroll"><table><tr><th>Priorité</th><th>Constat</th><th>Ressource</th><th>Sévérité</th>
<th>Contrôle</th><th>CSF 2.0</th></tr>{_findings(findings)}</table></div>
</main></body></html>"""
