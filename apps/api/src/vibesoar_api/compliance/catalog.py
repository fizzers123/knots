"""The compliance catalog for requests: frameworks and regimes (NFR-13).

Once the ``compliance`` configuration domain is loaded in this process (FT-050, ADR 0017
CF-052), the version in PROD decides: ``active_compliance()``, verified by the loader
before it decides, and changed only through the life cycle (owner approval by
compliance, four-eyes promotion). Until then (before the domain's first activation, or
while its baseline is held for an installation's own data directory) the data directory
decides, as before: ``VIBESOAR_COMPLIANCE_DATA_DIR``, else the demo data shipped with
``vibesoar_compliance``. The cache reloads when a file changes. Invalid data answers
``500 internal`` for every compliance request until it is fixed; there is no silent
fallback. Once the domain has an activation but nothing loadable in this process, every
compliance route answers 503 ``compliance_config_unavailable`` (FT-093, G16): the data
directory never decides in the version's place, and every other route keeps working
(NFR-12).
"""

import logging
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from fastapi import Depends
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.config_runtime.scope import require_domain
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.tickets.deps import PrincipalDep
from vibesoar_compliance import Catalog, CatalogCache, CatalogError
from vibesoar_compliance.config.active import active_compliance
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import ErrorCode

log = logging.getLogger(__name__)


class ComplianceSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_COMPLIANCE_", env_file=".env", extra="ignore"
    )

    data_dir: Path | None = None


@lru_cache(maxsize=1)
def catalog_cache() -> CatalogCache:
    return CatalogCache(ComplianceSettings().data_dir)


def get_catalog() -> Catalog:
    """FastAPI dependency. Tests override it with a catalog of their own directory. 503
    ``compliance_config_unavailable`` while the domain is activated and nothing is loadable
    (FT-093)."""
    loaded = active_compliance()
    if loaded is not None:
        return loaded.catalog()
    require_domain(ConfigDomainId.COMPLIANCE)
    return catalog_from(catalog_cache())


def catalog_from(cache: CatalogCache) -> Catalog:
    """The catalog of ``cache``, or ``500 internal`` when the data is invalid."""
    try:
        return cache.get()
    except CatalogError as error:
        log.error("compliance data invalid", extra={"error": str(error)})
        raise ApiError(
            500, ErrorCode.INTERNAL, "Compliance data is invalid; ask compliance to fix it"
        ) from None


def _catalog_of_caller(
    _principal: PrincipalDep, catalog: Annotated[Catalog, Depends(get_catalog)]
) -> Catalog:
    """The caller is authenticated before the catalog is read, so an anonymous request is
    answered 401 and learns nothing of the domain's state (FT-093)."""
    return catalog


CatalogDep = Annotated[Catalog, Depends(_catalog_of_caller)]
