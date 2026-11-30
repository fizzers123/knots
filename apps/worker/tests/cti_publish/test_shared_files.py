"""The sighting's code is the same byte for byte in the API and the worker (AN-034): the
API previews and requests what the worker checks again and sends."""

from pathlib import Path
from typing import Final

import pytest

ROOT: Final = Path(__file__).resolve().parents[4]
API: Final = ROOT / "apps" / "api" / "src" / "vibesoar_api" / "cti"
WORKER: Final = ROOT / "apps" / "worker" / "src" / "vibesoar_worker" / "cti_publish"


@pytest.mark.parametrize("name", ["sighting.py", "incident.py"])
def test_the_copies_are_the_same(name: str) -> None:
    assert (API / name).read_bytes() == (WORKER / name).read_bytes()
