"""Gate de pull request : seuls les NOUVEAUX chemins d'attaque bloquent.

Un scan classique échoue sur la dette existante, et finit désactivé. Ici on
compare deux instantanés (branche cible et branche proposée) : l'équipe n'est
arrêtée que par ce que sa modification ouvre réellement.
"""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass
from pathlib import Path as File
from typing import Any

from .config import Config
from .graph import Path, analyse
from .model import Inventory, node_name
from .planner import Plan, plan


@dataclass
class Verdict:
    new: list[Path]
    closed: list[Path]
    kept: int
    plan: Plan | None

    @property
    def passed(self) -> bool:
        return not self.new


def compare(base: Inventory, head: Inventory, cfg: Config) -> Verdict:
    before = {p.key: p for p in analyse(base, cfg)}
    after = {p.key: p for p in analyse(head, cfg)}
    new = [p for k, p in after.items() if k not in before]
    closed = [p for k, p in before.items() if k not in after]
    return Verdict(new, closed, len(after) - len(new), plan(head, cfg) if new else None)


def markdown(v: Verdict) -> str:
    lines = [f"## PathBreaker : {'aucun nouveau chemin d’attaque' if v.passed else 'pull request bloquée'}", ""]  # fmt: skip
    lines.append(f"| Nouveaux chemins | Chemins fermés | Dette existante |\n|---|---|---|\n| {len(v.new)} | {len(v.closed)} | {v.kept} |")  # fmt: skip
    if v.new:
        lines += ["", "### Chemins ouverts par cette modification", ""]
        for p in v.new:
            lines.append(f"- **{p}**")
            lines += [f"  {i}. {e.label} (`{e.mitre}`)" for i, e in enumerate(p.edges, 1)]
    if v.plan:
        wanted = {k for p in v.new for k in p.fixes}
        useful = [f for f in v.plan.fixes if f.key in wanted]
        lines += ["", "### Correction la moins coûteuse", ""]
        lines += [f"{i}. {f.title}" for i, f in enumerate(useful, 1)]
    return "\n".join(lines) + "\n"


def _locate(name: str, folder: File) -> tuple[str, int]:
    """Retrouve dans le code Terraform la ligne qui déclare la ressource."""
    pattern = re.compile(rf'"{re.escape(name)}"')
    for file in sorted(folder.rglob("*.tf")):
        for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line):
                return file.as_posix(), number
    first = next(iter(sorted(folder.rglob("*.tf"))), folder / "main.tf")
    return first.as_posix(), 1


def _first_change(base: File, head: File) -> tuple[str, int] | None:
    """Première ligne Terraform modifiée ou ajoutée par la pull request."""
    for file in sorted(head.rglob("*.tf")):
        old = base / file.relative_to(head)
        before = old.read_text(encoding="utf-8").splitlines() if old.exists() else []
        after = file.read_text(encoding="utf-8").splitlines()
        blocks = difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes()
        for kind, _, _, start, _ in blocks:
            if kind in ("replace", "insert"):
                return file.as_posix(), start + 1
    return None


def _place(uri: str, line: int) -> dict[str, Any]:
    return {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}


def sarif(v: Verdict, infra: File, base_infra: File | None = None) -> dict[str, Any]:
    """Format lu par l'onglet Security de GitHub.

    GitHub n'affiche une alerte dans la pull request que si elle porte sur une
    ligne modifiée. On vise donc la modification, et on cite la ressource atteinte
    en complément.
    """
    changed = _first_change(base_infra, infra) if base_infra else None
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for p in v.new:
        edge = next((e for e in p.edges if e.fixes), p.edges[0])
        fix = edge.fixes[0] if edge.fixes else None
        rules.setdefault(
            edge.technique,
            {
                "id": edge.technique,
                "shortDescription": {"text": edge.label},
                "helpUri": f"https://attack.mitre.org/techniques/{edge.mitre.replace('.', '/')}/",
                "properties": {"security-severity": "9.0", "tags": ["security", edge.mitre]},
            },
        )
        node = fix.target if fix else edge.dst
        resource = _locate(node_name(node), infra)
        advice = f" Correction : {fix.title}." if fix else ""
        results.append(
            {
                "ruleId": edge.technique,
                "level": "error",
                "message": {"text": f"Nouveau chemin d'attaque : {p}.{advice}"},
                "partialFingerprints": {"pathKey": p.key},
                "locations": [{"physicalLocation": _place(*(changed or resource))}],
                "relatedLocations": [
                    {
                        "id": 1,
                        "physicalLocation": _place(*resource),
                        "message": {"text": "Ressource atteinte"},
                    }
                ],
            }
        )
    driver = {
        "name": "PathBreaker",
        "informationUri": "https://github.com/penelopeeckhar/pathbreaker",
        "rules": list(rules.values()),
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def write(path: str | File, content: str | dict[str, Any]) -> None:
    text = (
        content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False)
    )
    File(path).write_text(text, encoding="utf-8")
