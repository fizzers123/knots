"""The ``insider`` domain in the API (AN-021, ADR 0029 IR8): its owner and its 503 scope.

The domain's life cycle needs nothing else here: the pipeline of this package and the
loader of ``config_runtime`` serve every domain of the registry (``InsiderSpec``). Its owner
is ``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP`` (``dpo-ch``, role ``approver``; ADR 0029 Q4)
through ``owner_for`` (``settings.py``).

What this module gives the insider case routes (``vibesoar_api.insider_cases``, AN-022)
and the legal hold routes (``vibesoar_api.legal_holds``, AN-024):

- :data:`FAIL_CLOSED_ROUTE_IDS`: every contract route of the tag ``insider_cases`` that
  declares 503, which is every mutating one: opening, revealing (request and decision),
  extending (request and decision), collecting (request and decision), referring and
  closing. Each needs the ``insider`` version in force (the floors, the review date, the
  retention a closure starts). :data:`READ_ROUTE_IDS` are the others (the case, its stub,
  the subject for a reveal holder): they keep working;
- :data:`InsiderDep`: the ``CompiledInsider`` of the request, after authentication (an
  anonymous caller is answered 401 and learns nothing of the domain's state). It answers
  503 ``insider_config_unavailable`` (``details.domain: insider``) when the domain has an
  activation and nothing loadable (G16, FT-093), **and** while no version is loaded at all:
  there is no source of before, so nothing decides in its place (fail closed);
- :func:`insider_for_release`: for ``requestLegalHoldRelease`` and
  ``decideLegalHoldRelease`` of a hold that covers an insider case (the release starts the
  case's retention, IR7): the version in force, or the same 503. A hold over other tickets
  only never reads the domain.

Every other route keeps working; ``/readyz`` stays 200 and names ``insider`` degraded.
The refusal writes nothing (no audit record, no activity entry), as every refusal.
"""

from typing import Annotated, Final

import structlog
from fastapi import Depends

from vibesoar_api.config_runtime.scope import require_domain, unavailable_error
from vibesoar_api.tickets.deps import PrincipalDep
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.routes import ROUTES
from vibesoar_policy.config.insider.active import active_insider
from vibesoar_policy.config.insider.compiled import CompiledInsider

log = structlog.get_logger("vibesoar.config")

DOMAIN: Final = ConfigDomainId.INSIDER
INSIDER_TAG: Final = "insider_cases"
INSIDER_ROUTE_IDS: Final = frozenset(r.operation_id for r in ROUTES if r.tag == INSIDER_TAG)
FAIL_CLOSED_ROUTE_IDS: Final = frozenset(
    r.operation_id for r in ROUTES if r.tag == INSIDER_TAG and 503 in r.all_errors
)
"""The insider case routes that fail closed with the ``insider`` domain (and only they)."""
READ_ROUTE_IDS: Final = INSIDER_ROUTE_IDS - FAIL_CLOSED_ROUTE_IDS
"""The reads of existing cases: they never read the domain, and keep working."""
HOLD_RELEASE_ROUTE_IDS: Final = frozenset({"requestLegalHoldRelease", "decideLegalHoldRelease"})
"""A hold's release over an insider case needs the domain too (:func:`insider_for_release`)."""


def insider_in_force() -> CompiledInsider:
    """The ``insider`` version of the running request, or 503 ``insider_config_unavailable``.
    Past ``require_domain`` the domain has an activation but nothing loadable (G16)."""
    loaded = active_insider()
    if loaded is not None:
        return loaded
    require_domain(DOMAIN)
    log.warning("config.domain_not_loaded", domain=DOMAIN.value)
    raise unavailable_error(DOMAIN)


def insider_for_release(*, covers_insider_case: bool) -> CompiledInsider | None:
    """For the release of a legal hold (AN-024): ``None`` when the hold covers no insider
    case (the domain is not read), else the version in force or 503."""
    return insider_in_force() if covers_insider_case else None


def _insider_of_caller(_principal: PrincipalDep) -> CompiledInsider:
    """The caller is authenticated before the domain is read (FT-093)."""
    return insider_in_force()


InsiderDep = Annotated[CompiledInsider, Depends(_insider_of_caller)]
