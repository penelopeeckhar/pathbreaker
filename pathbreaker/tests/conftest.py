from pathlib import Path

import pytest

from pathbreaker.collect import Collector
from pathbreaker.config import Config
from pathbreaker.lab.twin import Twin

ROOT = Path(__file__).parent.parent


@pytest.fixture(scope="session")
def cfg():
    return Config.load(ROOT / "pathbreaker.yml")


@pytest.fixture(scope="session")
def twin():
    with Twin() as running:
        yield running


@pytest.fixture(scope="session")
def vulnerable(twin):
    twin.reset()
    return Collector(twin.session(), twin.endpoint).collect()


@pytest.fixture(scope="session")
def hardened(twin):
    twin.reset(hardened=True)
    return Collector(twin.session(), twin.endpoint).collect()
