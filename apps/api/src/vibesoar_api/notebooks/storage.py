"""Where a notebook's versions are kept (ND13): the tables of the life cycles it continues.

- **Flow kinds** (Silver, Gold, Decide, Enrich): a ``flows`` row with ``capability_id``,
  ``notebook_kind`` and ``notebook_stem`` (migration 0027) and its ``flow_versions``. A
  moved flow keeps its row and its id (``moved_from_path``); a new notebook gets the id
  ``<capability>--<stem>``. Its versions carry ``manifest_sha256`` (the SHA-256 of
  ``capability.yaml`` at the commit), which tells them from the flow versions of its
  history (``flows/<id>/``, ``manifest_sha256`` empty).
- **Request kinds** (Bronze intake, Bronze requests, Act): ``connector_versions`` rows
  with ``connector_id = <capability>--<stem>``: one chain per notebook, with the compiled
  definition (the source's manifest plus the notebook's requests, ND1), its checks, test,
  scenario and shadow runs, owner approvals and activations, so every connector table and
  rule applies unchanged. ``--`` is never in a stem nor in a capability, so the id is
  unambiguous and never a product's connector id. The runtime loaders of ``content`` only
  load the product ids they know (``CONTENT_IDS``), so these rows change nothing they
  send; the first version continues the numbering of the source's connector definition
  (``legacyConnectorId``).

The source's emergency stop (K18) is a ``stop`` row of ``connector_activations`` with the
**source** id, the same row the connector routes write: it stops every request of the
source at once, on ``content`` as on ``notebooks``.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.connector_content import CONNECTOR_IN_PROD_STATUSES
from vibesoar_contracts.enums import Capability, ErrorCode
from vibesoar_contracts.flows import IN_PROD_STATUSES as FLOW_IN_PROD
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.notebooks import (
    REQUEST_KINDS,
    REQUESTS_SUFFIX,
    NotebookKind,
    kind_of_stem,
)
from vibesoar_db import models as db

SEPARATOR: Final = "--"
MAX_ID: Final = 64


def storage_id(capability: Capability, stem: str) -> str | None:
    """``<capability>--<stem>``, or ``None`` when it does not fit an id (64 characters)."""
    value = f"{capability.value}{SEPARATOR}{stem}"
    return value if len(value) <= MAX_ID else None


def parse_storage_id(value: str) -> tuple[Capability, str] | None:
    head, separator, stem = value.partition(SEPARATOR)
    if not separator:
        return None
    try:
        capability = Capability(head)
    except ValueError:
        return None
    return (capability, stem) if kind_of_stem(stem) is not None else None


def notebook_source(kind: NotebookKind, stem: str) -> str | None:
    """The source a Bronze stem names (``bronze-<source>``, ``bronze-<source>-requests``)."""
    if kind is NotebookKind.BRONZE_REQUESTS:
        return stem.removeprefix("bronze-").removesuffix(REQUESTS_SUFFIX)
    if kind is NotebookKind.BRONZE_INTAKE:
        return stem.removeprefix("bronze-")
    if kind is NotebookKind.SILVER:
        return stem.removeprefix("silver-")
    return None


def not_found(what: str = "Notebook") -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


def conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def forbidden(reason: str = "no_rule") -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason})


@dataclass
class FlowNotebook:
    """A flow-kind notebook: its ``flows`` row and versions, oldest first."""

    capability: Capability
    stem: str
    kind: NotebookKind
    flow: db.Flow
    versions: list[db.FlowVersion]

    @property
    def notebook_id(self) -> str:
        return f"{self.capability.value}/{self.stem}"

    def version(self, number: int) -> db.FlowVersion:
        found = next((v for v in self.versions if v.version == number), None)
        if found is None:
            raise not_found("Notebook version")
        return found

    @property
    def prod(self) -> db.FlowVersion | None:
        return next((v for v in self.versions if v.status in FLOW_IN_PROD), None)

    @property
    def in_test(self) -> db.FlowVersion | None:
        return next((v for v in self.versions if v.status is FlowVersionStatus.IN_TEST), None)


@dataclass
class RequestNotebook:
    """A request-kind notebook: its chain of ``connector_versions``, oldest first."""

    capability: Capability
    stem: str
    kind: NotebookKind
    connector_id: str
    versions: list[db.ConnectorVersion]

    @property
    def notebook_id(self) -> str:
        return f"{self.capability.value}/{self.stem}"

    def version(self, number: int) -> db.ConnectorVersion:
        found = next((v for v in self.versions if v.version == number), None)
        if found is None:
            raise not_found("Notebook version")
        return found

    @property
    def prod(self) -> db.ConnectorVersion | None:
        return next((v for v in self.versions if v.status in CONNECTOR_IN_PROD_STATUSES), None)


Found = FlowNotebook | RequestNotebook


async def flow_row(
    session: AsyncSession, capability: Capability, stem: str, *, lock: bool = False
) -> db.Flow | None:
    statement = select(db.Flow).where(
        db.Flow.capability_id == capability, db.Flow.notebook_stem == stem
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement.execution_options(populate_existing=True))


async def flow_versions(
    session: AsyncSession, flow_id: str, *, lock: bool = False
) -> list[db.FlowVersion]:
    statement = (
        select(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id)
        .order_by(db.FlowVersion.version)
    )
    if lock:
        statement = statement.with_for_update()
    return list(await session.scalars(statement.execution_options(populate_existing=True)))


async def connector_rows(
    session: AsyncSession, connector_id: str, *, lock: bool = False
) -> list[db.ConnectorVersion]:
    statement = (
        select(db.ConnectorVersion)
        .where(db.ConnectorVersion.connector_id == connector_id)
        .order_by(db.ConnectorVersion.version)
    )
    if lock:
        statement = statement.with_for_update()
    return list(await session.scalars(statement.execution_options(populate_existing=True)))


async def find(
    session: AsyncSession, capability: Capability, stem: str, *, lock: bool = False
) -> Found | None:
    """The notebook ``<capability>/<stem>`` with its versions, or ``None``."""
    kind = kind_of_stem(stem)
    if kind is None:
        return None
    if kind in REQUEST_KINDS:
        connector_id = storage_id(capability, stem)
        if connector_id is None:
            return None
        rows = await connector_rows(session, connector_id, lock=lock)
        if not rows:
            return None
        return RequestNotebook(capability, stem, kind, connector_id, rows)
    flow = await flow_row(session, capability, stem, lock=lock)
    if flow is None or flow.notebook_kind is not kind:
        return None
    return FlowNotebook(
        capability, stem, kind, flow, await flow_versions(session, flow.id, lock=lock)
    )


async def require(
    session: AsyncSession, capability: Capability, stem: str, *, lock: bool = False
) -> Found:
    found = await find(session, capability, stem, lock=lock)
    if found is None:
        raise not_found()
    return found


async def last_number(session: AsyncSession, connector_id: str) -> int:
    return await connector_store.last_number(session, connector_id)


async def legacy_prod(session: AsyncSession, source_id: str | None) -> db.ConnectorVersion | None:
    """The source's own connector definition in PROD (the history a notebook continues)."""
    if source_id is None:
        return None
    return await connector_store.prod_row(session, source_id)


async def legacy_last_number(session: AsyncSession, source_id: str | None) -> int:
    if source_id is None:
        return 0
    value = await session.scalar(
        select(func.max(db.ConnectorVersion.version)).where(
            db.ConnectorVersion.connector_id == source_id
        )
    )
    return int(value or 0)


async def notebook_connector_ids(session: AsyncSession) -> list[str]:
    """Every request-kind notebook chain (``<capability>--<stem>``)."""
    rows = await session.scalars(
        select(db.ConnectorVersion.connector_id)
        .where(db.ConnectorVersion.connector_id.like(f"%{SEPARATOR}%"))
        .distinct()
    )
    return sorted(r for r in rows if parse_storage_id(r) is not None)


async def rows_by_id(session: AsyncSession, ids: Sequence[UUID]) -> dict[UUID, db.ConnectorVersion]:
    if not ids:
        return {}
    rows = await session.scalars(select(db.ConnectorVersion).where(db.ConnectorVersion.id.in_(ids)))
    return {r.id: r for r in rows}


__all__ = [
    "SEPARATOR",
    "FlowNotebook",
    "Found",
    "RequestNotebook",
    "conflict",
    "connector_rows",
    "find",
    "flow_row",
    "flow_versions",
    "forbidden",
    "legacy_last_number",
    "legacy_prod",
    "not_found",
    "notebook_connector_ids",
    "notebook_source",
    "parse_storage_id",
    "require",
    "rows_by_id",
    "storage_id",
]
