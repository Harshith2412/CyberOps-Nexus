import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.common.util import iso  # noqa: E402
from backend.context import Context  # noqa: E402
from backend.detection.testing import BASE_TS, load_fixture_intel  # noqa: E402
from lab.simulator.inventory import build_inventory  # noqa: E402


@pytest.fixture
def inventory():
    return build_inventory()


@pytest.fixture
def ctx(inventory):
    c = Context(inventory)
    load_fixture_intel(c)
    return c


@pytest.fixture
def tmpdir_path():
    return Path(tempfile.mkdtemp(prefix="nexus-test-"))


@pytest.fixture(scope="session")
def sim_platform():
    """Full dev-dataset run, shared by read-only e2e/API tests."""
    from backend.api.app import bootstrap_platform
    return bootstrap_platform(Path(tempfile.mkdtemp(prefix="nexus-sess-")))


def mk(ctx, i=0, t=0.0, **f):
    """Build a normalized, enriched, validated event at BASE_TS + t."""
    from backend.normalization.schema import validate
    ev = {"event_id": f"t-{i}-{t}", "schema_version": "1.0", "event_source": "test", "verification_class": "CONTRACT_TESTED",
          "_ts": BASE_TS + t, "event_time": iso(BASE_TS + t), **f}
    ev = ctx.enrich(ev)
    assert validate(ev) == [], validate(ev)
    return ev
