"""Ligne de commande : python -m pathbreaker <commande>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3

from . import gate, report
from .collect import Collector
from .config import Config
from .controls import check, prioritise
from .fixes import Remediator
from .graph import analyse
from .model import Inventory, merge
from .planner import Plan, plan
from .sigma import load_rules

ROOT = Path(__file__).resolve().parent.parent


def _collect(args: argparse.Namespace) -> Inventory:
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    return Collector(session, args.endpoint).collect(args.scp)


def _print_plan(paths: int, result: Plan) -> None:
    print(f"\n{paths} chemin(s) d'attaque")
    for i, (fix, left) in enumerate(zip(result.fixes, result.curve, strict=True), 1):
        print(f"  {i}. {fix.title}  ->  reste {left}")
    if result.remaining:
        print(f"  {len(result.remaining)} chemin(s) reposent sur des accès métier requis")


def scan(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    if not args.snapshot:
        inv = _collect(args)
    elif len(args.snapshot) == 1:
        inv = Inventory.load(args.snapshot[0])
    else:
        inv = merge({Path(f).stem: Inventory.load(f) for f in args.snapshot})
    if args.save:
        inv.save(args.save)
    paths, result = analyse(inv, cfg), plan(inv, cfg)
    for p in paths:
        print(f"[chemin] {p}{' (conditionnel)' if p.conditional else ''}")
    _print_plan(len(paths), result)
    if args.report:
        findings = prioritise(check(inv), paths, result.fixes)
        page = report.html(inv, paths, result, findings, load_rules(args.detections))
        gate.write(args.report, page)
        print(f"Rapport : {args.report}")
    if args.expect is not None and len(paths) != args.expect:
        print(f"ÉCHEC : {args.expect} chemin(s) attendu(s), {len(paths)} trouvé(s)")
        return 1
    return 0


def run_gate(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    verdict = gate.compare(Inventory.load(args.base), Inventory.load(args.head), cfg)
    text = gate.markdown(verdict)
    print(text)
    if args.markdown:
        gate.write(args.markdown, text)
    if args.sarif:
        gate.write(args.sarif, gate.sarif(verdict, Path(args.infra), args.base_infra))
    return 0 if verdict.passed else 1


def remediate(args: argparse.Namespace) -> int:
    cfg, inv = Config.load(args.config), _collect(args)
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    tool = Remediator(session, inv, args.endpoint)
    journal = Path(args.journal)
    if (args.apply or args.rollback) and args.confirm_account != inv.account:
        print(f"Refus : ajouter --confirm-account {inv.account} pour modifier ce compte.")
        return 2
    if args.rollback:
        for record in reversed(json.loads(journal.read_text(encoding="utf-8"))):
            tool.rollback(record)
            print(f"annulé : {record['title']}")
        journal.unlink()
        return 0
    result = plan(inv, cfg)
    _print_plan(result.before, result)
    if not args.apply:
        print("\nSimulation seulement. Ajouter --apply pour exécuter.")
        return 0
    if journal.exists():
        print(f"Refus : {journal} existe déjà. Annuler ou archiver ce journal d'abord.")
        return 2
    done: list[dict[str, object]] = []
    for fix in result.fixes:
        done.append(tool.apply(fix))
        gate.write(journal, json.dumps(done, indent=2))  # écrit à chaque étape, même en cas d'échec
        print(f"appliqué : {fix.title}")
    left = analyse(_collect(args), cfg)
    print(f"{len(left)} chemin(s) après correction. Annulation possible avec {journal}.")
    return 0 if len(left) == len(result.remaining) else 1


def demo(args: argparse.Namespace) -> int:
    """Tout le scénario sur le jumeau : analyse, attaque, correction, nouvelle attaque."""
    from .lab.replay import replay_all
    from .lab.twin import Twin

    cfg, rules = Config.load(args.config), load_rules(args.detections)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with Twin() as twin:

        def look() -> Inventory:
            return Collector(twin.session(), twin.endpoint).collect()

        def fixed() -> None:
            twin.reset()
            inv = look()
            tool = Remediator(twin.session(), inv, twin.endpoint)
            for fix in plan(inv, cfg).fixes:
                tool.apply(fix)

        twin.reset()
        inv = look()
        inv.save(out / "inventaire.json")
        paths, result = analyse(inv, cfg), plan(inv, cfg)
        findings = prioritise(check(inv), paths, result.fixes)
        print(f"{len(findings)} constats de configuration", end="")
        _print_plan(len(paths), result)

        print("\nRejeu des attaques")
        before = replay_all(twin, cfg, paths, twin.reset)
        after = replay_all(twin, cfg, paths, fixed)
    events = [e for r in before for s in r.steps for e in s.events]
    for one, two in zip(before, after, strict=True):
        alerts = sum(any(r.matches(e) for r in rules for e in s.events) for s in one.steps)
        print(
            f"  {one.path}\n    avant : {'RÉUSSIE' if one.reached else 'bloquée'}"
            f" ({alerts} étape(s) détectée(s)), après : {'RÉUSSIE' if two.reached else 'bloquée'}"
            f" à l'étape {len(two.steps)} (preuve : {two.steps[-1].proof})"
        )
    gate.write(out / "cloudtrail.json", json.dumps({"Records": events}, indent=2))
    gate.write(out / "rapport.html", report.html(inv, paths, result, findings, rules, (before, after)))  # fmt: skip
    print(f"\nRapport : {out / 'rapport.html'}")
    return 0 if all(r.reached for r in before) and not any(r.reached for r in after) else 1


def demo_org(args: argparse.Namespace) -> int:
    """Deux comptes sans chemin d'attaque pris séparément, un chemin une fois réunis."""
    from .lab.org import seed_org
    from .lab.twin import Twin

    cfg = Config.load(args.config)
    with Twin() as running:
        inventories = {
            name: Collector(session, running.endpoint).collect()
            for name, session in seed_org(running).items()
        }
    for name, inv in inventories.items():
        print(f"compte {name} seul : {len(analyse(inv, cfg))} chemin(s)")
    whole = merge(inventories)
    paths, result = analyse(whole, cfg), plan(whole, cfg)
    print("\nles deux comptes réunis :")
    for p in paths:
        print(f"  [chemin] {p}")
    _print_plan(len(paths), result)
    if args.report:
        findings = prioritise(check(whole), paths, result.fixes)
        page = report.html(whole, paths, result, findings, load_rules(args.detections))
        gate.write(args.report, page)
        print(f"Rapport : {args.report}")
    return 0 if paths and not result.remaining else 1


def twin(args: argparse.Namespace) -> int:
    """Laisse un jumeau allumé, pour y lancer Terraform ou l'AWS CLI."""
    import threading

    from .lab.twin import Twin

    with Twin(args.port) as t:
        if args.seed:
            t.reset(hardened=args.seed == "hardened")
        print(f"Jumeau AWS sur {t.endpoint} (Ctrl+C pour arrêter)", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            print("arrêt")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pathbreaker", description=__doc__)
    sub = p.add_subparsers(required=True)

    def command(name: str, func: object, text: str, aws: bool = False) -> argparse.ArgumentParser:
        c = sub.add_parser(name, help=text)
        c.set_defaults(func=func)
        c.add_argument("--config", default=ROOT / "pathbreaker.yml")
        c.add_argument("--detections", default=ROOT / "detections")
        if aws:
            c.add_argument("--endpoint", help="URL du jumeau ; absent = vrai compte AWS")
            c.add_argument("--profile")
            c.add_argument("--region", default="eu-west-3")
            c.add_argument("--scp", help="dossier de Service Control Policies à prendre en compte")
        return c

    c = command("scan", scan, "analyser un compte", aws=True)
    c.add_argument(
        "--snapshot", nargs="+",
        help="analyser des inventaires JSON ; plusieurs fichiers = plusieurs comptes",
    )  # fmt: skip
    c.add_argument("--save", help="enregistrer l'inventaire JSON")
    c.add_argument("--report", help="écrire le rapport HTML")
    c.add_argument("--expect", type=int, help="échouer si le nombre de chemins diffère")

    c = command("gate", run_gate, "comparer deux inventaires (pull request)")
    c.add_argument("base")
    c.add_argument("head")
    c.add_argument("--infra", default="infra")
    c.add_argument("--base-infra", type=Path, help="même dossier dans la branche cible")
    c.add_argument("--markdown")
    c.add_argument("--sarif")

    c = command("remediate", remediate, "corriger, ou annuler une correction", aws=True)
    c.add_argument("--apply", action="store_true")
    c.add_argument("--rollback", action="store_true")
    c.add_argument("--confirm-account")
    c.add_argument("--journal", default="pathbreaker-journal.json")

    c = command("demo", demo, "scénario complet sur le jumeau AWS")
    c.add_argument("--out", default="out")

    c = command("demo-org", demo_org, "chemin d'attaque entre deux comptes AWS")
    c.add_argument("--report", help="écrire le rapport HTML")

    c = command("twin", twin, "démarrer un jumeau AWS local")
    c.add_argument("--port", type=int, default=5000)
    c.add_argument("--seed", choices=["vulnerable", "hardened"])
    return p


def main() -> int:
    # Une console Windows en cp1252 ne sait pas afficher les flèches des chemins.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = parser().parse_args()
    return int(args.func(args))
