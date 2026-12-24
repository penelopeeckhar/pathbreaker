"""Jumeau AWS éphémère : un serveur moto local, jetable, sans compte ni facture."""

from __future__ import annotations

import contextlib
import logging
import os
import urllib.request
from collections.abc import Iterator

import boto3
import botocore.session
from botocore.loaders import Loader
from moto.server import ThreadedMotoServer

from . import moto_patch
from .seed import seed

REGION = "eu-west-3"
_LOADER = Loader(include_default_search_paths=True)


class Twin:
    def __init__(self, port: int = 0) -> None:
        moto_patch.install()
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
        # Évite que moto cherche Docker : les fonctions Lambda ne sont jamais exécutées ici.
        os.environ.setdefault("MOTO_DOCKER_LAMBDA_IMAGE", "inutilise")
        self._server = ThreadedMotoServer(ip_address="127.0.0.1", port=port, verbose=False)
        self.keys: dict[str, dict[str, str]] = {}

    def __enter__(self) -> Twin:
        self._server.start()
        host, port = self._server.get_host_and_port()
        self.endpoint = f"http://{host}:{port}"
        return self

    def __exit__(self, *_: object) -> None:
        self._server.stop()

    def session(self, *credentials: str) -> boto3.Session:
        """Session AWS vers le jumeau. Sans argument : l'auditeur, avec des identifiants factices."""
        key, secret, token = (*(credentials or ("test", "test")), None)[:3]
        core = botocore.session.get_session()
        core.register_component("data_loader", _LOADER)  # évite de relire 50 Mo de JSON
        return boto3.Session(key, secret, token, region_name=REGION, botocore_session=core)

    def _post(self, path: str, body: bytes = b"") -> None:
        req = urllib.request.Request(  # noqa: S310
            f"{self.endpoint}/moto-api/{path}",
            data=body,
            headers={"Content-Type": "text/plain"},
            method="POST",
        )
        urllib.request.urlopen(req).close()  # noqa: S310  # nosec B310 (URL locale)

    def reset(self, hardened: bool = False) -> None:
        self._post("reset")
        self.keys = seed(self.session(), self.endpoint, hardened)

    @contextlib.contextmanager
    def enforced(self) -> Iterator[None]:
        """Dans ce bloc, moto vérifie les permissions IAM de chaque appel."""
        self._post("reset-auth", b"0")
        try:
            yield
        finally:
            self._post("reset-auth", b"inf")
