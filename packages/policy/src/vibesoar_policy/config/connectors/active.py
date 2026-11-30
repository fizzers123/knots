"""The ``connectors`` version a request or job resolves instances and providers with (FT-061).

``active_connectors()`` is a ``ContextVar``: ``None`` while no ``connectors`` version is
loaded in this process (before the domain's first activation, or in a test without a
loader), and then the sources of before configuration decide: the instance derived from
the environment (``vibesoar_worker.connectors.instances``, byte-identical to the shipped
baseline) and the ``step_providers`` rows. Once a version is loaded, the configuration
runtime binds it for every request and job with :func:`use_connectors`.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_policy.config.connectors.compiled import CompiledConnectors

_ACTIVE: ContextVar[CompiledConnectors | None] = ContextVar(
    "vibesoar_policy_connectors", default=None
)


def active_connectors() -> CompiledConnectors | None:
    """The loaded ``connectors`` version, or ``None``: the sources of before decide."""
    return _ACTIVE.get()


@contextmanager
def use_connectors(compiled: CompiledConnectors) -> Iterator[CompiledConnectors]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
