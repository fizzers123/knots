"""Every test of ``packages/policy/tests`` runs twice (CF-011, ADR 0017 section 4):

- ``[code]``: with the golden snapshot (the Python tables before configuration) as the
  baseline;
- ``[baseline-document]``: with the compiled baseline document as the baseline.

Both are made **the** baseline for the test (``policy_sources.rebind``): the default of
``active_policy()``, ``BASELINE`` and every module alias of its tables. No test is
changed; a test module that sets ``SINGLE_POLICY_SOURCE = True`` (the guardrail sweep,
which takes its policy as an argument) runs once.
"""

import sys
from pathlib import Path
from types import ModuleType

import pytest

sys.path.append(str(Path(__file__).parent))

from policy_sources import SOURCES, bindings, rebind, source

_FOUND: list[tuple[ModuleType, str, str | None]] = []


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "policy_source" not in metafunc.fixturenames:
        return
    if getattr(metafunc.module, "SINGLE_POLICY_SOURCE", False):
        return
    metafunc.parametrize("policy_source", SOURCES, indirect=True)


@pytest.fixture(autouse=True)
def policy_source(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str | None:
    """The source this test runs with; ``None`` for a module that runs once."""
    name: str | None = getattr(request, "param", None)
    if name is None:
        return None
    if not _FOUND:
        _FOUND.extend(bindings())
    rebind(source(name), monkeypatch.setattr, _FOUND)
    return name
