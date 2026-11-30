"""Which domains refuse only the jobs that need them (AN-049, NFR-12, ADR 0017 G16).

The worker's counterpart of the API's ``vibesoar_api.config_runtime.scope`` (FT-093). The
same four domains are scoped (a test checks the two lists are equal):

- **RBAC** decides every job: without a loadable RBAC version no job runs;
- **``sla``, ``compliance``, ``privacy``, ``insider``, ``lint``** (:data:`SCOPED`): with nothing
  loadable, only the jobs that need the domain (``needs``) are refused; every other job
  runs, and the domain is fenced off inside it (``vibesoar_policy.config.fence``), so a
  declaration that is too small fails closed instead of reading the sources of before;
- **every other domain** (``connectors``, ``detection``, ``response``) with nothing loadable
  refuses every job, as before, until its consumers are scoped as well.

Nothing here writes: a refusal is a failed job that the queue retries (``retry``).
"""

from collections.abc import Set
from typing import Final

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_worker.config.core.state import Snapshot

SCOPED: Final[frozenset[ConfigDomainId]] = frozenset(
    {
        ConfigDomainId.SLA,
        ConfigDomainId.COMPLIANCE,
        ConfigDomainId.PRIVACY,
        ConfigDomainId.INSIDER,
        ConfigDomainId.LINT,
    }
)
"""The domains whose unavailability refuses only the jobs that need them."""

REASON: Final = "config_unavailable"
"""The reason of every refusal, scoped or not (as before AN-049)."""


def _ordered(domains: Set[ConfigDomainId]) -> tuple[ConfigDomainId, ...]:
    return tuple(d for d in ConfigDomainId if d in domains)


def rbac_down(snapshot: Snapshot, rbac: Snapshot) -> bool:
    """Whether RBAC itself has nothing loadable. ``snapshot`` is the loader's whole
    snapshot, ``rbac`` RBAC's own. An unavailable snapshot that names no domain is RBAC's
    own refusal."""
    if snapshot.available:
        return False
    return not snapshot.unavailable or not rbac.available


def blocking(
    snapshot: Snapshot, rbac: Snapshot, needs: frozenset[ConfigDomainId] | None
) -> tuple[ConfigDomainId, ...]:
    """The domains that refuse a job with these ``needs`` (``None``: not declared, it needs
    every domain), in ``ConfigDomainId`` order; empty when the job may run."""
    if snapshot.available:
        return ()
    if rbac_down(snapshot, rbac):
        return (ConfigDomainId.RBAC,)
    down = set(snapshot.unavailable)
    if needs is None:
        return _ordered(down)
    return _ordered({d for d in down if d not in SCOPED or d in needs})


def blocks_every_job(snapshot: Snapshot, rbac: Snapshot) -> bool:
    """RBAC or a domain outside :data:`SCOPED` has nothing loadable: no job runs."""
    return bool(blocking(snapshot, rbac, frozenset()))


def unavailable(snapshot: Snapshot, rbac: Snapshot) -> tuple[ConfigDomainId, ...]:
    """Every domain with nothing loadable, RBAC included, in ``ConfigDomainId`` order."""
    if snapshot.available:
        return ()
    down = set(snapshot.unavailable)
    if rbac_down(snapshot, rbac):
        down.add(ConfigDomainId.RBAC)
    return _ordered(down)


def degraded(snapshot: Snapshot) -> tuple[ConfigDomainId, ...]:
    """The scoped domains the snapshot names unavailable, in ``ConfigDomainId`` order."""
    return _ordered({d for d in snapshot.unavailable if d in SCOPED})


__all__ = [
    "REASON",
    "SCOPED",
    "blocking",
    "blocks_every_job",
    "degraded",
    "rbac_down",
    "unavailable",
]
