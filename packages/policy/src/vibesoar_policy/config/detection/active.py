"""The ``detection`` version a request or job decides with (FT-030).

``active_detection()`` is a ``ContextVar``: ``None`` while no ``detection`` version is
loaded in this process (before the domain's first activation, or in a test without a
loader). Then:

- the **standing rules** are the shipped baseline (:func:`standing_in_force`), which is
  KN-013's table of before, byte for byte (the golden snapshot);
- **no operational suppression** applies and none can be created, approved or renewed
  (``guardrails_unavailable``): signals flow as if no suppression existed (fail visible,
  ADR 0025 S1).

Once a version is loaded, the configuration runtime binds it for every request and job
with :func:`use_detection`.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_policy.config.detection.compiled import (
    CompiledDetection,
    StandingTable,
    SuppressionGuardrails,
)

_ACTIVE: ContextVar[CompiledDetection | None] = ContextVar(
    "vibesoar_policy_detection", default=None
)


def active_detection() -> CompiledDetection | None:
    """The loaded ``detection`` version, or ``None``."""
    return _ACTIVE.get()


def guardrails_in_force() -> SuppressionGuardrails | None:
    """The guardrails of the loaded version; ``None``: no operational suppression applies."""
    loaded = _ACTIVE.get()
    return None if loaded is None else loaded.guardrails


def standing_in_force() -> StandingTable:
    """The standing rules of the loaded version, else the shipped baseline (KN-013's)."""
    loaded = _ACTIVE.get()
    if loaded is not None:
        return loaded.standing
    from vibesoar_policy.config.detection.compiler import compile_baseline

    return compile_baseline().standing


@contextmanager
def use_detection(compiled: CompiledDetection) -> Iterator[CompiledDetection]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
