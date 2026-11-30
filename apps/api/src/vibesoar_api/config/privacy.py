"""The ``privacy`` domain in the API (AN-012, ADR 0028 PD6): its 503 scope for the breach
routes.

The domain's life cycle needs nothing here: the pipeline of this package and the loader of
``config_runtime`` serve every domain of the registry (``PrivacySpec``), and its owner is
``owner_for``'s default, ``VIBESOAR_CONFIG_OWNER_GROUP`` (``ciso-office``, role
``approver``; ADR 0028 Q6, no new setting).

What this module gives the breach routes (``vibesoar_api.breaches``, AN-013):

- :data:`BREACH_ROUTE_IDS`: every contract route of the tag ``breaches``; each needs the
  ``privacy`` version in force (the register too: it shows the controllers);
- :data:`PrivacyDep`: the ``CompiledPrivacy`` of the request, after authentication (an
  anonymous caller is answered 401 and learns nothing of the domain's state). It answers 503
  ``privacy_config_unavailable`` (``details.domain: privacy``) when the domain has an
  activation and nothing loadable (G16, FT-093), **and** while no version is loaded at all:
  unlike ``compliance`` there is no source of before, so nothing decides in its place (fail
  closed). Every other route keeps working; ``/readyz`` stays 200 and names ``privacy``
  degraded.

The refusal writes nothing (no audit record, no activity entry), as every refusal.
"""

from typing import Annotated, Final

import structlog
from fastapi import Depends

from vibesoar_api.config_runtime.scope import require_domain, unavailable_error
from vibesoar_api.tickets.deps import PrincipalDep
from vibesoar_compliance.privacy.active import active_privacy
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.routes import ROUTES

log = structlog.get_logger("vibesoar.config")

DOMAIN: Final = ConfigDomainId.PRIVACY
BREACH_TAG: Final = "breaches"
BREACH_ROUTE_IDS: Final = frozenset(r.operation_id for r in ROUTES if r.tag == BREACH_TAG)
"""The routes that fail closed with the ``privacy`` domain (and only they)."""


def privacy_in_force() -> CompiledPrivacy:
    """The ``privacy`` version of the running request, or 503 ``privacy_config_unavailable``.
    Past ``require_domain`` the domain has an activation but nothing loadable (G16)."""
    loaded = active_privacy()
    if loaded is not None:
        return loaded
    require_domain(DOMAIN)
    log.warning("config.domain_not_loaded", domain=DOMAIN.value)
    raise unavailable_error(DOMAIN)


def _privacy_of_caller(_principal: PrincipalDep) -> CompiledPrivacy:
    """The caller is authenticated before the domain is read (FT-093)."""
    return privacy_in_force()


PrivacyDep = Annotated[CompiledPrivacy, Depends(_privacy_of_caller)]
