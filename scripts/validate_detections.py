"""Confronte les règles Sigma à de vrais journaux CloudTrail publics.

Usage :
    git clone https://github.com/invictus-ir/aws_dataset
    python scripts/validate_detections.py aws_dataset/CloudTrail
"""

import json
import sys
from collections import Counter
from pathlib import Path

from pathbreaker.sigma import load_rules

events = []
for file in sorted(Path(sys.argv[1]).rglob("*.json")):
    events += json.loads(file.read_text(encoding="utf-8")).get("Records", [])

print(f"{len(events)} événements, {len({e['eventName'] for e in events})} API différentes\n")
print("| Règle | Alertes | API en cause |\n|---|---:|---|")
for rule in load_rules(Path(__file__).parent.parent / "detections"):
    hits = Counter(e["eventName"] for e in events if rule.matches(e))
    names = ", ".join(f"{n} ({c})" for n, c in hits.most_common(6)) or "-"
    print(f"| {rule.file[:2]} {rule.title} | {sum(hits.values())} | {names} |")
