"""The two sources of the equivalence proof (CF-011, ADR 0017 section 4).

- ``code``: the golden snapshot ``golden/policy-2026-11.json``, the rule tables as they
  were in Python before configuration, loaded as a ``PolicySet``;
- ``baseline-document``: the shipped baseline document compiled
  (``vibesoar_policy.config.compiler.compile_baseline``).

:func:`rebind` makes one of them **the** baseline for everything already imported: the
``ContextVar`` default of ``active_policy()``, ``vibesoar_policy.BASELINE`` and every
module-level alias of it or of one of its tables (``engine.RULES``, ``from ... import
ROLE_ORDER`` in the API). Identity checks (``active_policy() is BASELINE``,
``requirement is ROUTED_REQUIREMENTS[...]``) then hold for the chosen source, so the
existing tests run unchanged against it.

Used two ways:

- ``conftest.py`` of ``packages/policy/tests`` runs every test twice, once per source;
- as a pytest plugin for the API's authorization tests in CI (job
  ``policy:config-equivalence``)::

      VIBESOAR_POLICY_SOURCE=baseline-document PYTHONPATH=packages/policy/tests \\
          uv run pytest -p policy_sources apps/api/tests/tickets ...

  Unset, the plugin changes nothing; any other value is a usage error.
"""

import os
import sys
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from dataclasses import fields
from functools import cache
from pathlib import Path
from types import ModuleType

import pytest

from vibesoar_policy import active, baseline
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.policy_set import PolicySet

SOURCE_ENV = "VIBESOAR_POLICY_SOURCE"
CODE = "code"
BASELINE_DOCUMENT = "baseline-document"
SOURCES = (CODE, BASELINE_DOCUMENT)
GOLDEN = Path(__file__).parent / "golden" / "policy-2026-11.json"
REPO = Path(__file__).resolve().parents[3]
VENV = REPO / ".venv"

type Setter = Callable[[object, str, object], None]


@cache
def source(name: str) -> PolicySet:
    """The ``PolicySet`` of one source, built once per process."""
    if name == CODE:
        return PolicySet.from_json(GOLDEN.read_bytes())
    if name == BASELINE_DOCUMENT:
        return compile_baseline().policy
    msg = f"{SOURCE_ENV} is {CODE!r} or {BASELINE_DOCUMENT!r}"
    raise ValueError(msg)


def _ours(module: ModuleType) -> bool:
    if module.__name__.startswith("vibesoar_"):
        return True
    path = getattr(module, "__file__", None)
    if not isinstance(path, str):
        return False
    resolved = Path(path).resolve()
    return resolved.is_relative_to(REPO) and not resolved.is_relative_to(VENV)


def _modules() -> Iterator[ModuleType]:
    for module in list(sys.modules.values()):
        if isinstance(module, ModuleType) and _ours(module):
            yield module


def bindings() -> list[tuple[ModuleType, str, str | None]]:
    """Every module attribute that is ``BASELINE`` (field ``None``) or one of its tables
    (the field's name), among the repository's loaded modules.

    An empty frozenset or tuple is a shared singleton, never an alias, so only the
    non-empty tables are looked for."""
    real = baseline.BASELINE
    targets: dict[int, str | None] = {id(real): None}
    for f in fields(PolicySet):
        value = getattr(real, f.name)
        if value:
            targets[id(value)] = f.name
    found: list[tuple[ModuleType, str, str | None]] = []
    for module in _modules():
        for attribute, value in list(vars(module).items()):
            if id(value) in targets and attribute != "__builtins__":
                found.append((module, attribute, targets[id(value)]))
    return found


def rebind(
    policy: PolicySet, setattr_: Setter, found: list[tuple[ModuleType, str, str | None]]
) -> None:
    """Make ``policy`` the baseline of every binding in ``found`` and the default of
    ``active_policy()``."""
    if policy != baseline.BASELINE:
        msg = "a policy source must equal BASELINE: the equivalence proof failed"
        raise AssertionError(msg)
    for module, attribute, field_name in found:
        setattr_(module, attribute, policy if field_name is None else getattr(policy, field_name))
    setattr_(active, "_ACTIVE", ContextVar("vibesoar_policy_active", default=policy))


def pytest_configure(config: pytest.Config) -> None:
    """The pytest plugin of the CI job ``policy:config-equivalence``."""
    name = os.environ.get(SOURCE_ENV)
    if name is None:
        return
    if name not in SOURCES:
        msg = f"{SOURCE_ENV}={name!r}: use {CODE!r} or {BASELINE_DOCUMENT!r}"
        raise pytest.UsageError(msg)
    rebind(source(name), setattr, bindings())
    config.stash[_CHOSEN] = name


_CHOSEN = pytest.StashKey[str]()


def pytest_report_header(config: pytest.Config) -> str | None:
    name = config.stash.get(_CHOSEN, None)
    if name is None:
        return None
    return f"policy source: {name} (policy sha256 {source(name).sha256()})"
