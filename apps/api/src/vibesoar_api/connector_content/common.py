"""Helpers every step of the connector life cycle shares: the one outbox event per step
with the justification, and reading a version's files back from its commit."""

from knots.repository import ContentRepository, RepositoryError
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import files, store
from vibesoar_api.connector_content.files import ConnectorFiles
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.kernel.events import emit
from vibesoar_connectors_mock.remote.wire import (
    LAKEHOUSE_PROFILES,
    OAUTH_PRODUCTS,
    PROFILES,
    TAXII_CREDENTIALS,
)
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_db import models as db

AGGREGATE_VERSION = "connector_version"
AGGREGATE_CONNECTOR = "connector"
MODELLED = (
    frozenset(p.connector_id for p in PROFILES)
    | frozenset(p.connector_id for p in LAKEHOUSE_PROFILES)
    | OAUTH_PRODUCTS
    | TAXII_CREDENTIALS
) - CODE_CONNECTORS
"""The products the mock world models (the products, the Databricks workspace, LY-030,
Exabeam, FT-021, and the TAXII 2.1 server's reader and writer, AN-031, AN-034,
``vibesoar_connectors_mock.taxii``): only these have a TEST stage (K13)."""


def promotable(connector_id: str) -> bool:
    return connector_id in MODELLED


def payload(row: db.ConnectorVersion, **extra: JsonValue) -> dict[str, JsonValue]:
    """Ids and hashes of the version: never a document, a rendered path or a value."""
    return {
        "connectorId": row.connector_id,
        "version": row.version,
        "origin": row.origin.value,
        "commitSha": row.commit_sha,
        "contentSha256": row.content_sha256,
        "compiledSha256": row.compiled_sha256,
        "author": row.author_id,
        **extra,
    }


def emit_step(
    session: AsyncSession,
    actor_id: str | None,
    event_type: str,
    row: db.ConnectorVersion,
    body: dict[str, JsonValue],
    *,
    justification: str | None = None,
) -> None:
    """One event: one audit record and no activity entry (no work item, BD-001). A step of
    the life cycle from deploy-test on passes the justification (K15): its own at
    deploy-test and promotion, the version's after that."""
    if justification is not None:
        body = {**body, "justification": justification}
    emit(
        session,
        event_type=event_type,
        aggregate_type=AGGREGATE_VERSION,
        aggregate_id=f"{row.connector_id}:{row.version}",
        actor_id=actor_id,
        payload=body,
    )


def emit_connector(
    session: AsyncSession,
    actor_id: str | None,
    event_type: str,
    aggregate_id: str,
    body: dict[str, JsonValue],
) -> None:
    """One event about the connectors as a whole (the sync), audited, no work item."""
    emit(
        session,
        event_type=event_type,
        aggregate_type=AGGREGATE_CONNECTOR,
        aggregate_id=aggregate_id,
        actor_id=actor_id,
        payload=body,
    )


async def read_files(
    repository: ContentRepository, settings: ConnectorContentSettings, row: db.ConnectorVersion
) -> ConnectorFiles:
    """The version's files from its commit (or the shipped baseline). Raises
    ``RepositoryError``."""
    if row.commit_sha is None:
        return files.baseline_files(settings.baseline_dir, row.connector_id)
    return await files.files_at(repository, row.connector_id, row.commit_sha)


async def verified_files(
    repository: ContentRepository, settings: ConnectorContentSettings, row: db.ConnectorVersion
) -> ConnectorFiles:
    """The version's files read again and hashed: 409 when they no longer match."""
    try:
        found = await read_files(repository, settings, row)
    except RepositoryError:
        raise store.conflict(
            "The content repository cannot be read", "repository_unavailable"
        ) from None
    if found.content_sha256 != row.content_sha256:
        raise store.conflict("The files at the commit do not match the version", "hash_mismatch")
    return found


async def files_or_none(
    repository: ContentRepository,
    settings: ConnectorContentSettings,
    row: db.ConnectorVersion | None,
) -> ConnectorFiles | None:
    """The verified files, or ``None`` (an unreadable or changed set is never used)."""
    if row is None:
        return None
    try:
        found = await read_files(repository, settings, row)
    except RepositoryError:
        return None
    return found if found.content_sha256 == row.content_sha256 else None
