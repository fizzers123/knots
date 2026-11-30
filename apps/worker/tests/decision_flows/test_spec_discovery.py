"""Capability specs are found in ``vibesoar_worker.<package>.decision_spec`` by every
process, including the scenario child that imports none of the capabilities itself."""

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

import vibesoar_worker
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows import decisions


@pytest.fixture
def fresh_registry(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    """A registry copy and a fresh discovery for one test. Afterwards the copy is dropped
    and so is every ``decision_spec`` module the test's discovery imported: otherwise
    the real registry would never see those modules again (they stay in ``sys.modules``,
    so a later discovery would not run their ``register`` calls)."""
    before = set(sys.modules)
    monkeypatch.setattr(decisions, "_REGISTRY", dict(decisions._REGISTRY))
    monkeypatch.setattr(decisions, "_discovered", False)
    monkeypatch.setattr(vibesoar_worker, "__path__", [*vibesoar_worker.__path__, str(tmp_path)])
    yield tmp_path
    for name in set(sys.modules) - before:
        module = sys.modules[name]
        in_tmp = str(getattr(module, "__file__", "") or "").startswith(str(tmp_path))
        if name.endswith(f".{decisions.SPEC_MODULE}") or in_tmp:
            del sys.modules[name]


def _package(root: Path, name: str, spec_source: str) -> None:
    package = root / name
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "decision_spec.py").write_text(spec_source)


def test_a_capability_spec_module_is_discovered(fresh_registry: Path) -> None:
    decisions._REGISTRY.pop(DecisionPoint.IDENTITY_JML, None)
    _package(
        fresh_registry,
        "fakecap",
        "from vibesoar_contracts.flows import DecisionPoint\n"
        "from vibesoar_worker.flows.decisions import DecisionSpec, register\n"
        "register(DecisionSpec(DecisionPoint.IDENTITY_JML, finding_kinds=frozenset({'fake'})))\n",
    )

    spec = decisions.spec_for(DecisionPoint.IDENTITY_JML)

    assert spec.finding_kinds == frozenset({"fake"})
    assert DecisionPoint.IDENTITY_JML in decisions.registered()


def test_a_broken_spec_module_registers_nothing(fresh_registry: Path) -> None:
    """The point keeps an empty catalog: its findings are rejected, fail closed."""
    decisions._REGISTRY.pop(DecisionPoint.IDENTITY_SOD, None)
    _package(fresh_registry, "brokencap", "raise RuntimeError('broken')\n")

    spec = decisions.spec_for(DecisionPoint.IDENTITY_SOD)

    assert spec.finding_kinds == frozenset()
    assert spec.default is None


def test_discovery_runs_once(fresh_registry: Path) -> None:
    decisions.spec_for(DecisionPoint.SAMPLE_SCORE)
    _package(
        fresh_registry,
        "latecap",
        "raise AssertionError('must not be imported after the first discovery')\n",
    )

    decisions.spec_for(DecisionPoint.SAMPLE_SCORE)


def test_the_real_registry_keeps_every_spec_after_a_fresh_discovery(
    fresh_registry: Path,
) -> None:
    """Runs a discovery into the copy; the teardown must leave the real registry able to
    discover the same modules again (checked by the test below in the same process)."""
    decisions.spec_for(DecisionPoint.SAMPLE_SCORE)


def test_discovery_after_a_fresh_registry_still_registers() -> None:
    import importlib

    names = [n for n in sys.modules if n.endswith(f".{decisions.SPEC_MODULE}")]
    for name in names:
        assert importlib.import_module(name) is sys.modules[name]
    assert DecisionPoint.SAMPLE_SCORE in decisions.registered()
