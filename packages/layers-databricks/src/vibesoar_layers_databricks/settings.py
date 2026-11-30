"""The Databricks backend's connector instance and limits (``VIBESOAR_LAYERS_DATABRICKS_*``).

Until ADR 0017's ``connectors`` domain (CF-053) holds connector instances as
configuration, the instance is derived from the environment, as the worker's K9 resolver
does for the product connectors. It is **configuration, never content** (LG12):

- the workspace URL (``…/databricks`` on the mock world, the workspace's private endpoint
  in a bank) and the OAuth token URL, both checked against the egress allowlist
  (``VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST``, CG2) by the broker;
- the OAuth client id of the shipper, by default the per-environment principal of the
  reference (``sp-knots-shipper-prod`` for ``knots_prod``, LY-033); in Azure it is the
  Entra application id of that principal;
- the **reference** of its client secret (``layers-databricks/api-token``), resolved by the
  secrets provider on every token request, never a value (CG1, NFR-08);
- the catalog, the SQL warehouse and the classification cap (default ``confidential``;
  anything above it is refused when the process starts, LG8).

Every value but the secret reference goes into the adapter's configuration hash, so a
change needs a new conformance report (LAYERS L14).
"""

import re
from pathlib import Path
from typing import Final, Literal, Self

from pydantic import Field, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import DEFAULT_EXTERNAL_CAP
from vibesoar_layers.conformance.grants import PRINCIPAL_NAMES, LakehousePrincipal
from vibesoar_policy.classification import rank

MiB: Final = 1024 * 1024
MAX_FILE_BYTES: Final = 64 * MiB
"""ADR 0019 section 6.2: at most 64 MiB per shipped file."""
CATALOGS: Final = ("knots_prod", "knots_test")
ENVIRONMENTS: Final = {"knots_prod": "prod", "knots_test": "test"}
SECRET_REF: Final = "layers-databricks/api-token"  # noqa: S105 - a reference, not a value
_TENANT: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def shipper_principal(catalog: str) -> str:
    """The reference's display name of the shipper of ``catalog`` (LY-033)."""
    return f"{PRINCIPAL_NAMES[LakehousePrincipal.SHIPPER]}-{ENVIRONMENTS[catalog]}"


class DatabricksSettingsError(ValueError):
    """A setting the adapter refuses at start. Names the variables, never their values."""

    def __init__(self, variables: list[str]) -> None:
        self.variables = variables
        super().__init__("Databricks backend settings refused: " + ", ".join(variables))


class DatabricksSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_LAYERS_DATABRICKS_", env_file=".env", extra="ignore", frozen=True
    )

    instance_id: str = Field(default="layers-databricks", pattern=r"^[a-z][a-z0-9-]{1,63}$")
    """The connector instance's id (what an activation names, ``instanceId``)."""
    workspace_url: str = Field(default="http://mock-world:8010/databricks", max_length=500)
    token_url: str = Field(
        default="http://mock-world:8010/databricks/oidc/v1/token", max_length=500
    )
    client_id: str | None = Field(
        default=None, min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:@/-]+$"
    )
    """``None``: the reference's principal of the catalog (``sp-knots-shipper-prod``)."""
    secret_ref: str = Field(default=SECRET_REF, min_length=1, max_length=200)
    catalog: Literal["knots_prod", "knots_test"] = "knots_prod"
    warehouse_id: str = Field(default="5f3a9c1e7b2d4a60", pattern=r"^[0-9a-f]{16}$")
    tenant: str | None = None
    """The mock world's tenant header (``X-Mock-World-Tenant``); ``None`` in a bank."""
    cap: Classification = DEFAULT_EXTERNAL_CAP
    max_file_bytes: int = Field(default=MAX_FILE_BYTES, ge=MiB, le=MAX_FILE_BYTES)
    """Uncompressed NDJSON per file; the gzipped file is never larger."""
    read_page_rows: int = Field(default=100, ge=1, le=1000)
    """Rows per replay statement (keyset paging), so one answer stays below the limit."""
    timeout_seconds: float = Field(default=30.0, gt=0, le=120)
    """Per attempt of one call (an upload of up to 64 MiB, a statement's wait)."""
    max_response_bytes: int = Field(default=16 * MiB, ge=MiB, le=32 * MiB)
    statement_wait_seconds: int = Field(default=10, ge=5, le=50)
    statement_poll_seconds: float = Field(default=1.0, gt=0, le=30)
    statement_deadline_seconds: float = Field(default=120.0, gt=0, le=900)
    ship_interval_seconds: int = Field(default=60, ge=10, le=3600)
    """The ship task's schedule (``vibesoar.layers.ship``, every minute): the canary step
    ``bronze_shipped`` allows this plus 2 minutes."""
    secrets_file: Path = DEV_SECRETS_FILE
    """The demo's secrets provider file (``VIBESOAR_LAYERS_DATABRICKS_SECRETS_FILE``)."""
    ingest_wait_seconds: float = Field(default=330.0, ge=0, le=3600)
    """``vs-layers conformance`` against a bank's workspace: how long the harness waits
    after an upload before it reads the backend's side (the ingest job runs every 5
    minutes). Tests and demo tools pass their own settle step instead."""

    @model_validator(mode="after")
    def _checked(self) -> Self:
        if rank(self.cap) > rank(DEFAULT_EXTERNAL_CAP):
            msg = "cap"
            raise ValueError(msg)
        if self.tenant is not None and not _TENANT.fullmatch(self.tenant):
            msg = "tenant"
            raise ValueError(msg)
        return self

    @property
    def shipper(self) -> str:
        """The OAuth client id of the shipper."""
        return self.client_id if self.client_id is not None else shipper_principal(self.catalog)


def load_settings() -> DatabricksSettings:
    """The settings of this process; refuses a cap above ``confidential`` (``cap_too_high``,
    LG8) and anything out of bounds when the process starts, never clamped."""
    try:
        return DatabricksSettings()
    except ValidationError as error:
        names = sorted(
            {
                "VIBESOAR_LAYERS_DATABRICKS_" + str(e["loc"][0]).upper()
                for e in error.errors(include_input=False)
                if e["loc"]
            }
            or {"VIBESOAR_LAYERS_DATABRICKS_*"}
        )
        raise DatabricksSettingsError(names) from None
