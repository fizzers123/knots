"""The ``compliance`` version a request decides with (FT-050).

``active_compliance()`` is a ``ContextVar``: ``None`` while no ``compliance`` version is
loaded in this process (before the domain's first activation, while its baseline is held
for an installation's own data directory, or in a test without a loader). Then the data
directory decides, as before configuration (``VIBESOAR_COMPLIANCE_DATA_DIR``, else the
shipped data, byte-identical to the baseline). Once a version is loaded, the configuration
runtime binds it for every request with :func:`use_compliance`
(``ComplianceSpec.bind``), and the files no longer decide anything.

A reporting clock that started under an earlier version keeps its due times, or the
earlier ones of the version in force (``in_flight``).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.fence import check

_ACTIVE: ContextVar[CompiledCompliance | None] = ContextVar(
    "vibesoar_compliance_active", default=None
)


def active_compliance() -> CompiledCompliance | None:
    """The loaded ``compliance`` version, or ``None``: the data directory decides. Raises
    inside a job while the domain is down (AN-049)."""
    check(ConfigDomainId.COMPLIANCE)
    return _ACTIVE.get()


@contextmanager
def use_compliance(compiled: CompiledCompliance) -> Iterator[CompiledCompliance]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
