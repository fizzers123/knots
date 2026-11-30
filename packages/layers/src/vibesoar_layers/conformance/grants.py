"""What the suite expects the lakehouse side to grant (ADR 0019 section 6.1, LY-033).

The conformance cases prove what the adapter does; these constants state what the
Databricks side must allow it, and nothing more, as data. The reference Terraform
(``infra/lakehouse/databricks/grants.json``) must equal them, a test compares the two.

- ``shipper`` (``sp-knots-shipper``, KNOTS' only identity): it uploads to the landing
  volume (``ship_idempotent``, ``testing_marked``) and reads ``bronze.events`` and the
  Silver tables back (``read_back_hash``, ``reconcile``, ``read_batches``,
  ``purge_effective``'s probe). It never holds ``MODIFY``: KNOTS cannot alter or delete
  what it shipped, which is what makes reconciliation meaningful;
- ``ingest`` (the run-as identity of ``knots-bronze-ingest``): it reads the volume and
  appends to the tables;
- ``retention`` (``knots-retention`` and ``knots-optimize``): ``DELETE`` (``MODIFY`` with
  ``SELECT`` for the predicate), ``VACUUM`` and ``OPTIMIZE``.

People have no grants. Names are relative to the catalog (``knots_prod`` or
``knots_test``); ``""`` is the catalog itself. Privileges use Unity Catalog's API names.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final


class LakehousePrincipal(StrEnum):
    SHIPPER = "shipper"
    INGEST = "ingest"
    RETENTION = "retention"


class Securable(StrEnum):
    CATALOG = "catalog"
    SCHEMA = "schema"
    VOLUME = "volume"
    TABLE = "table"


class WorkspaceObject(StrEnum):
    SQL_WAREHOUSE = "sql_warehouse"
    CLUSTER_POLICY = "cluster_policy"


@dataclass(frozen=True, slots=True)
class LakehouseGrant:
    principal: LakehousePrincipal
    securable: Securable
    name: str
    privileges: frozenset[str]


@dataclass(frozen=True, slots=True)
class WorkspacePermission:
    principal: LakehousePrincipal
    object: WorkspaceObject
    level: str


P = LakehousePrincipal
S = Securable

PRINCIPAL_NAMES: Final[dict[LakehousePrincipal, str]] = {
    P.SHIPPER: "sp-knots-shipper",
    P.INGEST: "sp-knots-ingest",
    P.RETENTION: "sp-knots-retention",
}
"""Display names; the reference adds the environment (``-prod``, ``-test``)."""

LANDING_VOLUME: Final = "bronze.landing"
BRONZE_TABLE: Final = "bronze.events"
SILVER_TABLES: Final = ("silver.signals", "silver.entities_daily")
OPS_TABLE: Final = "ops.shipments"
TABLES: Final = (BRONZE_TABLE, *SILVER_TABLES, OPS_TABLE)


def _uses(principal: LakehousePrincipal, *schemas: str) -> tuple[LakehouseGrant, ...]:
    return (
        LakehouseGrant(principal, S.CATALOG, "", frozenset({"USE_CATALOG"})),
        *(LakehouseGrant(principal, S.SCHEMA, s, frozenset({"USE_SCHEMA"})) for s in schemas),
    )


def _on_tables(
    principal: LakehousePrincipal, tables: tuple[str, ...], *privileges: str
) -> tuple[LakehouseGrant, ...]:
    return tuple(LakehouseGrant(principal, S.TABLE, t, frozenset(privileges)) for t in tables)


LAKEHOUSE_GRANTS: Final[tuple[LakehouseGrant, ...]] = (
    *_uses(P.SHIPPER, "bronze", "silver"),
    LakehouseGrant(P.SHIPPER, S.VOLUME, LANDING_VOLUME, frozenset({"WRITE_VOLUME"})),
    *_on_tables(P.SHIPPER, (BRONZE_TABLE, *SILVER_TABLES), "SELECT"),
    *_uses(P.INGEST, "bronze", "silver", "ops"),
    LakehouseGrant(P.INGEST, S.VOLUME, LANDING_VOLUME, frozenset({"READ_VOLUME"})),
    *_on_tables(P.INGEST, TABLES, "MODIFY"),
    *_uses(P.RETENTION, "bronze", "silver", "ops"),
    *_on_tables(P.RETENTION, TABLES, "MODIFY", "SELECT"),
)
"""Every Unity Catalog grant of the three principals, per catalog; nothing else."""

WORKSPACE_PERMISSIONS: Final[tuple[WorkspacePermission, ...]] = (
    WorkspacePermission(P.SHIPPER, WorkspaceObject.SQL_WAREHOUSE, "CAN_USE"),
    WorkspacePermission(P.INGEST, WorkspaceObject.CLUSTER_POLICY, "CAN_USE"),
    WorkspacePermission(P.RETENTION, WorkspaceObject.CLUSTER_POLICY, "CAN_USE"),
)
"""Workspace permissions of the three principals: the shipper's one warehouse (the
Statement Execution API), the jobs' cluster policy."""
