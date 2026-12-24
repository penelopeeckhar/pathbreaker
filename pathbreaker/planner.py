"""Le plus petit effort de correction qui coupe tous les chemins d'attaque.

Chaque chemin donne l'ensemble des corrections capables de le couper. Il faut
choisir une correction dans chaque ensemble, au coût total minimal : c'est le
problème de l'ensemble intersectant (hitting set), cousin du Min-Cut, sauf
qu'une même correction peut supprimer plusieurs arêtes à la fois.

On résout par ajout progressif de contraintes :
  1. choisir la solution optimale pour les chemins déjà connus ;
  2. la simuler sur une copie de l'inventaire et reconstruire le graphe ;
  3. s'il reste un chemin, l'ajouter aux contraintes et recommencer.

Le résultat est donc vérifié par une réévaluation complète, pas seulement par le
retrait d'arêtes sur un dessin.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import Config
from .fixes import DEFAULT_EFFORT, Fix, simulate
from .graph import Path, analyse
from .model import Inventory


@dataclass
class Plan:
    fixes: list[Fix]
    effort: int
    before: int
    remaining: list[Path] = field(default_factory=list)  # chemins impossibles à couper
    curve: list[int] = field(default_factory=list)  # chemins restants après chaque correction


def effort_of(fix: Fix, cfg: Config) -> int:
    return cfg.effort.get(fix.kind, DEFAULT_EFFORT[fix.kind])


def min_hitting_set(
    sets: list[frozenset[str]], cost: dict[str, int], depth: dict[str, int] | None = None
) -> frozenset[str]:
    """Solution exacte par séparation et évaluation (branch and bound).

    À effort égal, on préfère couper au plus près de l'entrée (`depth` le plus faible).
    """
    depth = depth or {}
    best: tuple[int, int, int, tuple[str, ...]] | None = None

    def bound(open_sets: list[frozenset[str]]) -> int:
        """Minorant : des ensembles disjoints demandent chacun leur propre correction."""
        used: set[str] = set()
        total = 0
        for s in sorted(open_sets, key=len):
            if not used & s:
                used |= s
                total += min(cost[f] for f in s)
        return total

    def explore(chosen: frozenset[str], spent: int, open_sets: list[frozenset[str]]) -> None:
        nonlocal best
        if not open_sets:
            rank = sum(depth.get(f, 0) for f in chosen)
            candidate = (spent, len(chosen), rank, tuple(sorted(chosen)))
            if best is None or candidate < best:
                best = candidate
            return
        if best is not None and spent + bound(open_sets) > best[0]:
            return
        pivot = min(open_sets, key=lambda s: (len(s), sorted(s)))
        for fix in sorted(pivot, key=lambda f: (cost[f], f)):
            explore(chosen | {fix}, spent + cost[fix], [s for s in open_sets if fix not in s])

    explore(frozenset(), 0, sets)
    return frozenset(best[3]) if best else frozenset()


def plan(inv: Inventory, cfg: Config) -> Plan:
    initial = analyse(inv, cfg)
    known: dict[str, Fix] = {}
    constraints: set[frozenset[str]] = set()
    depth: dict[str, int] = {}

    def learn(paths: list[Path]) -> None:
        for path in paths:
            if path.fixes:
                known.update(path.fixes)
                constraints.add(frozenset(path.fixes))
                for rank, edge in enumerate(path.edges):
                    for fix in edge.fixes:
                        depth[fix.key] = min(rank, depth.get(fix.key, rank))

    learn(initial)
    while True:
        cost = {k: effort_of(f, cfg) for k, f in known.items()}
        chosen = [known[k] for k in sorted(min_hitting_set(list(constraints), cost, depth))]
        left = analyse(simulate(inv, chosen), cfg)
        blocking = [p for p in left if p.fixes]
        if not blocking:
            break
        size = len(constraints)
        learn(blocking)
        if len(constraints) == size:
            raise RuntimeError("une correction choisie n'a pas l'effet attendu")

    ordered, curve = _prioritise(inv, cfg, chosen)
    return Plan(ordered, sum(effort_of(f, cfg) for f in chosen), len(initial), left, curve)


def _prioritise(inv: Inventory, cfg: Config, fixes: list[Fix]) -> tuple[list[Fix], list[int]]:
    """Ordonne le plan : à chaque étape, la correction qui coupe le plus par unité d'effort."""
    done: list[Fix] = []
    curve: list[int] = []
    todo = list(fixes)
    current = len(analyse(inv, cfg))
    while todo:
        scored = []
        for fix in todo:
            left = len(analyse(simulate(inv, [*done, fix]), cfg))
            scored.append((-(current - left) / effort_of(fix, cfg), fix.key, left, fix))
        _, _, current, fix = min(scored, key=lambda s: s[:2])
        done.append(fix)
        todo.remove(fix)
        curve.append(current)
    return done, curve
