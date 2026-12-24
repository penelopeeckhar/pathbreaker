"""Contexte métier : ce que l'outil ne peut pas deviner à partir de la configuration AWS."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class Config:
    # Accès légitimes, à ne jamais couper : {"from": "role:x", "to": "s3:y", "why": "..."}
    required_access: list[dict[str, str]] = field(default_factory=list)
    # Ports publiés volontairement : {"workload": "ec2:web-front", "port": 443}
    public_services: list[dict[str, Any]] = field(default_factory=list)
    # Dépôts GitHub autorisés à prendre un rôle (valeurs exactes du claim « sub »)
    trusted_subjects: list[str] = field(default_factory=list)
    # Effort de correction, de 1 (réglage) à 5 (refonte)
    effort: dict[str, int] = field(default_factory=dict)
    # Hypothèse d'attaque : False = SSRF sur le service web, True = exécution de code
    assume_rce: bool = False
    # Réseaux d'administration, exclus des ports « ouverts au monde »
    internal_networks: list[str] = field(default_factory=lambda: ["10.0.0.0/8"])

    @classmethod
    def load(cls, path: str | Path | None) -> Config:
        if path is None:
            return cls()
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"clés inconnues dans {path} : {', '.join(sorted(unknown))}")
        return cls(**raw)

    def is_required(self, src: str, dst: str) -> bool:
        return any(r["from"] == src and r["to"] == dst for r in self.required_access)

    def is_public_service(self, workload: str, port: int) -> bool:
        return any(s["workload"] == workload and s["port"] == port for s in self.public_services)
