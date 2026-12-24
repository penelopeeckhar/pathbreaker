"""Petit moteur Sigma pour tester les règles sur des événements CloudTrail.

Il couvre le sous-ensemble utilisé dans detections/ : sélections, listes,
modificateurs contains / startswith / endswith / re / cidr, et conditions
and / or / not avec parenthèses. En production, les mêmes fichiers se
convertissent vers le SIEM avec sigma-cli.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .iam import as_list, wildcard

LEVELS = {"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible"}


def _get(event: dict[str, Any], dotted: str) -> Any:
    value: Any = event
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _in_network(value: str, network: str) -> bool:
    try:
        return ipaddress.ip_address(value) in ipaddress.ip_network(network)
    except ValueError:
        return False  # CloudTrail met parfois un nom de service à la place de l'adresse


def _match(actual: Any, expected: Any, modifier: str) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    if isinstance(expected, bool):
        return bool(actual) is expected
    a, e = str(actual).lower(), str(expected).lower()
    if modifier == "re":
        return re.search(str(expected), str(actual)) is not None
    if modifier == "cidr":
        return _in_network(str(actual), str(expected))
    tests = {
        "": lambda: wildcard(e, a),
        "contains": lambda: e in a,
        "startswith": lambda: a.startswith(e),
        "endswith": lambda: a.endswith(e),
    }
    if modifier not in tests:
        raise ValueError(f"modificateur Sigma non géré : {modifier}")
    return tests[modifier]()


def _selection(block: Any, event: dict[str, Any]) -> bool:
    if isinstance(block, list):  # liste de blocs : l'un ou l'autre
        return any(_selection(b, event) for b in block)
    for name, expected in block.items():
        dotted, _, modifier = name.partition("|")
        actual = _get(event, dotted)
        values = [None] if expected is None else as_list(expected)
        if not any(_match(actual, v, modifier) for v in values):
            return False
    return True


def _condition(text: str, results: dict[str, bool]) -> bool:
    """Analyse récursive : or < and < not. Aucun eval()."""
    tokens = re.findall(r"\(|\)|[\w*]+", text)

    def expr() -> bool:
        value = term()
        while tokens and tokens[0] == "or":
            tokens.pop(0)
            value = term() or value
        return value

    def term() -> bool:
        value = factor()
        while tokens and tokens[0] == "and":
            tokens.pop(0)
            value = factor() and value
        return value

    def factor() -> bool:
        word = tokens.pop(0)
        if word == "not":
            return not factor()
        if word == "(":
            value = expr()
            tokens.pop(0)
            return value
        return results[word]

    value = expr()
    if tokens:
        raise ValueError(f"condition Sigma mal formée : {text}")
    return value


@dataclass
class Rule:
    id: str
    title: str
    level: str
    detection: dict[str, Any]
    techniques: list[str] = field(default_factory=list)
    file: str = ""

    def matches(self, event: dict[str, Any]) -> bool:
        results = {k: _selection(v, event) for k, v in self.detection.items() if k != "condition"}
        return _condition(self.detection["condition"], results)


def load_rules(folder: str | Path) -> list[Rule]:
    rules = []
    for file in sorted(Path(folder).glob("*.yml")):
        raw = yaml.safe_load(file.read_text(encoding="utf-8"))
        rules.append(
            Rule(
                raw["id"], raw["title"], LEVELS[raw["level"]], raw["detection"],
                raw.get("pathbreaker", {}).get("techniques", []), file.name,
            )
        )  # fmt: skip
    return rules
