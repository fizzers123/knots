"""Which domains fail closed only for the routes that need them (FT-093, NFR-12).

ADR 0017's G16 stays: a domain with an activation but no loadable version never decides
anything, and nothing falls back to the sources of before or to the shipped baseline. What
FT-093 scopes is **where** that refusal is answered (ADR 0017, amendment of 2026-11-14):

- **RBAC** decides every request, so without it every request but ``/healthz`` and
  ``/readyz`` is answered 503 ``config_unavailable``, as before;
- **``sla``** decides the clocks of a new work item and of a change of priority: those
  routes answer 503 ``sla_config_unavailable`` (``tickets.sla``), so a work item is never
  created without its SLA; every other route keeps working;
- **``compliance``** decides the reporting regimes, obligations and their clocks: the
  compliance routes answer 503 ``compliance_config_unavailable`` (``compliance.catalog``);
  every other route keeps working;
- **``privacy``** decides the controllers, the risk method and the notice templates of a
  personal-data breach (AN-012, ADR 0028 PD6): the breach routes answer 503
  ``privacy_config_unavailable`` (``config.privacy``); every other route keeps working;
- **``insider``** decides the trigger kinds, the legal entities covered and the time limits
  of an insider risk case (AN-021, ADR 0029 IR8): every mutating insider case route and the
  release of a legal hold over a case answer 503 ``insider_config_unavailable``
  (``config.insider``); reads of existing cases and every other route keep working;
- **``lint``** decides the bank's own lint rules (AN-074): a content promotion refuses
  with ``lint_config_unavailable`` (``vibesoar_policy.config.lint.active.promotion_rules``),
  so content never passes rules nobody could check; sync and the editor show the KNOTS
  findings with the note ``bank_rules_unavailable``; every other route keeps working;
- **every other domain** (``connectors``, ``detection``, ``response``) keeps the refusal of
  every request until its consumers check it themselves: it is not in :data:`SCOPED`.

``/readyz`` stays 200 while only scoped domains are unavailable and names them
(``checks.configDegraded``), so a load balancer keeps the process; ``/healthz`` is never
refused. The refusals write nothing (no audit record, no activity entry), as every refusal.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

import structlog

from vibesoar_api.config_runtime.core.context import current_snapshot
from vibesoar_api.config_runtime.core.state import Snapshot
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import ErrorCode

log = structlog.get_logger("vibesoar.config")

SLA_UNAVAILABLE: Final = "sla_config_unavailable"
COMPLIANCE_UNAVAILABLE: Final = "compliance_config_unavailable"
PRIVACY_UNAVAILABLE: Final = "privacy_config_unavailable"
INSIDER_UNAVAILABLE: Final = "insider_config_unavailable"
LINT_UNAVAILABLE: Final = "lint_config_unavailable"
SCOPED: Final[Mapping[ConfigDomainId, str]] = MappingProxyType(
    {
        ConfigDomainId.SLA: SLA_UNAVAILABLE,
        ConfigDomainId.COMPLIANCE: COMPLIANCE_UNAVAILABLE,
        ConfigDomainId.PRIVACY: PRIVACY_UNAVAILABLE,
        ConfigDomainId.INSIDER: INSIDER_UNAVAILABLE,
        ConfigDomainId.LINT: LINT_UNAVAILABLE,
    }
)
"""The domains whose unavailability refuses only their own routes, with their reason codes."""
_MESSAGES: Final[Mapping[ConfigDomainId, str]] = MappingProxyType(
    {
        ConfigDomainId.SLA: "The SLA policies are unavailable",
        ConfigDomainId.COMPLIANCE: "The compliance configuration is unavailable",
        ConfigDomainId.PRIVACY: "The privacy configuration is unavailable",
        ConfigDomainId.INSIDER: "The insider configuration is unavailable",
        ConfigDomainId.LINT: "The bank's lint rules are unavailable",
    }
)


def blocks_every_request(snapshot: Snapshot, rbac: Snapshot | None) -> bool:
    """Whether ``snapshot`` refuses every request: RBAC itself has nothing loadable
    (``rbac``: RBAC's own snapshot, ``None`` when no loader runs), or a domain outside
    :data:`SCOPED` has nothing loadable. ``False`` while the snapshot is available."""
    if snapshot.available:
        return False
    if rbac is None or not rbac.available:
        return True
    return not snapshot.unavailable or any(d not in SCOPED for d in snapshot.unavailable)


def degraded(snapshot: Snapshot) -> tuple[ConfigDomainId, ...]:
    """The scoped domains ``snapshot`` names unavailable, in ``ConfigDomainId`` order."""
    return tuple(d for d in ConfigDomainId if d in SCOPED and d in snapshot.unavailable)


def domain_unavailable(domain: ConfigDomainId) -> bool:
    """Whether the running request's snapshot names ``domain`` unavailable (an activation,
    nothing loadable). ``False`` outside a request and before the domain's activation."""
    snapshot = current_snapshot()
    return snapshot is not None and domain in snapshot.unavailable


def unavailable_error(domain: ConfigDomainId) -> ApiError:
    """503 with the domain's reason code; never a value of the request."""
    return ApiError(
        503,
        ErrorCode.INTERNAL,
        _MESSAGES.get(domain, "The configuration is unavailable"),
        {"reason": SCOPED.get(domain, "config_unavailable"), "domain": domain.value},
    )


def require_domain(domain: ConfigDomainId) -> None:
    """Refuse (fail closed) when the running request's snapshot has no loadable version of
    ``domain``: the sources of before never decide in its place (G16)."""
    if domain_unavailable(domain):
        log.warning("config.domain_unavailable", domain=domain.value)
        raise unavailable_error(domain)


__all__ = [
    "COMPLIANCE_UNAVAILABLE",
    "INSIDER_UNAVAILABLE",
    "LINT_UNAVAILABLE",
    "PRIVACY_UNAVAILABLE",
    "SCOPED",
    "SLA_UNAVAILABLE",
    "blocks_every_request",
    "degraded",
    "domain_unavailable",
    "require_domain",
    "unavailable_error",
]
