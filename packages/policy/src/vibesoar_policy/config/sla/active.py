"""The ``sla`` version a request or job decides with (FT-040).

``active_sla()`` is a ``ContextVar``: ``None`` while no ``sla`` version is loaded in this
process (before the domain's first activation, or in a test without a loader), and then
the SLA sources of before configuration decide (the ``sla_policies`` table and
``vibesoar_policy.sla.VULNERABILITY_SLA_DAYS``, byte-identical to the shipped baseline).
Once a version is loaded, the configuration runtime binds it for every request and job
with :func:`use_sla`, and the table and the code table no longer decide anything a new
work item gets.

A promotion applies to work items created after the process loaded it. A running clock
keeps its due time: ``ticket_sla_clocks`` stores it when the work item is created, so a
later version never moves a deadline that was promised (FT-040, see the README).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.fence import check
from vibesoar_policy.config.sla.compiled import CompiledSla

_ACTIVE: ContextVar[CompiledSla | None] = ContextVar("vibesoar_policy_sla", default=None)


def active_sla() -> CompiledSla | None:
    """The loaded ``sla`` version, or ``None``: nothing loaded, the sources of before decide.
    Raises inside a job while the domain is down (AN-049)."""
    check(ConfigDomainId.SLA)
    return _ACTIVE.get()


@contextmanager
def use_sla(compiled: CompiledSla) -> Iterator[CompiledSla]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
