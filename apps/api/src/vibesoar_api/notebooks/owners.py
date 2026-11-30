"""The owner team of a capability (ADR 0024, NB-093): who gives the owner approval of a
request notebook (ADR 0018 K5, ADR 0021 section 6).

- **Declared** (O1): ``ownerGroupId`` of ``capabilities/<capability>/capability.yaml`` at
  the version's commit. It never approves its own version.
- **In force** (O3): ``ownerGroupId`` at the version of the capability's newest gated
  activation, of every request notebook of the capability (``promote``, ``upgrade`` or
  ``baseline``; never ``rollback``, ``break_glass``, ``stop`` or ``resume``). A baseline
  version has no commit: the release's shipped file is read. A file without the field
  was written before NB-093 and means ``VIBESOAR_CONFIG_OWNER_GROUP`` (M1), as does a
  capability the release does not ship and nothing activated yet. A file that cannot be
  read gives ``None``: the policy refuses ``owner_team_missing``.
- **Known** (O2): the assignment groups of the capability and the configured owner group.

Group ids only: no record value, no member list (membership is the IdP's group claim).
"""

import asyncio
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final
from uuid import UUID

from knots.repository import ContentRepository, RepositoryError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks.content import NotebookAt
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import SEPARATOR
from vibesoar_connector_sdk.content.capability import MANIFEST_FILE, read_manifest
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError
from vibesoar_contracts.connector_content import ConnectorActivationKind
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CAPABILITIES_FOLDER, OWNER_IN_FORCE_KINDS
from vibesoar_db import models as db
from vibesoar_policy.notebooks import OwnerTeamFacts

IN_FORCE_KINDS: Final = OWNER_IN_FORCE_KINDS
"""The activations that move the owner in force: gated or the release's (O3)."""


class _UnreadableError(Exception):
    """The file exists, or should, but cannot be read or is refused."""


def manifest_path(capability: Capability) -> str:
    return f"{CAPABILITIES_FOLDER}/{capability.value}/{MANIFEST_FILE}"


def _owner_of(capability: Capability, data: bytes, configured: str) -> str:
    """The manifest's owner group, or the configured one for a file without it (M1)."""
    try:
        manifest = read_manifest(capability, data)
    except NotebookRefusedError:
        raise _UnreadableError from None
    return manifest.manifest.owner_group_id or configured


def _shipped(baseline_dir: Path, capability: Capability) -> bytes | None:
    """The release's ``capability.yaml``; ``None`` when the release does not ship it."""
    path = baseline_dir / capability.value / MANIFEST_FILE
    if baseline_dir.is_symlink() or path.parent.is_symlink() or path.is_symlink():
        raise _UnreadableError
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        raise _UnreadableError from None


async def declared_at(
    repository: ContentRepository, capability: Capability, commit: str | None
) -> str | None:
    """``ownerGroupId`` at ``commit``; ``None`` without a commit, a file or the field."""
    if commit is None:
        return None
    try:
        data = await asyncio.to_thread(repository.read_path, commit, manifest_path(capability))
        manifest = read_manifest(capability, data)
    except (RepositoryError, NotebookRefusedError):
        return None
    return manifest.manifest.owner_group_id


def declared(at: NotebookAt | None) -> str | None:
    return None if at is None else at.manifest.manifest.owner_group_id


@dataclass(frozen=True)
class GatedActivation:
    """An activation of a request notebook of a capability that moves the owner in force
    (:data:`IN_FORCE_KINDS`, O3): ids, the version, its commit, who and when."""

    connector_id: str
    kind: ConnectorActivationKind
    version_id: UUID
    version: int
    commit_sha: str | None
    activated_by: str
    activated_at: datetime


async def gated_activations(
    session: AsyncSession, capability: Capability, *, limit: int = 1
) -> list[GatedActivation]:
    """The capability's gated activations (O3), newest first, at most ``limit``: the first
    one decides the owner in force."""
    prefix = f"{capability.value}{SEPARATOR}"
    rows = await session.execute(
        select(
            db.ConnectorVersion.connector_id,
            db.ConnectorActivation.kind,
            db.ConnectorVersion.id,
            db.ConnectorVersion.version,
            db.ConnectorVersion.commit_sha,
            db.ConnectorActivation.activated_by,
            db.ConnectorActivation.activated_at,
        )
        .join(db.ConnectorActivation, db.ConnectorActivation.version_id == db.ConnectorVersion.id)
        .where(
            db.ConnectorVersion.connector_id.startswith(prefix, autoescape=True),
            db.ConnectorActivation.kind.in_(sorted(IN_FORCE_KINDS)),
        )
        .order_by(db.ConnectorActivation.activated_at.desc(), db.ConnectorActivation.id.desc())
        .limit(limit)
    )
    return [GatedActivation(*row) for row in rows.tuples()]


async def owner_at(
    repository: ContentRepository,
    settings: NotebookSettings,
    configured: str,
    capability: Capability,
    commit: str | None,
) -> str | None:
    """The owner in force when the newest gated activation is at ``commit``: the file at
    the commit, or the release's when ``commit`` is ``None`` (a baseline, or nothing
    activated); M1 for a file without the field; ``None`` when it cannot be read."""
    try:
        if commit is None:
            shipped = await asyncio.to_thread(_shipped, settings.baseline_dir, capability)
            if shipped is None:
                return configured
            return _owner_of(capability, shipped, configured)
        try:
            data = await asyncio.to_thread(repository.read_path, commit, manifest_path(capability))
        except RepositoryError:
            raise _UnreadableError from None
        return _owner_of(capability, data, configured)
    except _UnreadableError:
        return None


async def in_force(
    session: AsyncSession,
    repository: ContentRepository,
    settings: NotebookSettings,
    configured: str,
    capability: Capability,
) -> str | None:
    """The owner in force of ``capability`` (O3, M1); ``None`` when it cannot be read."""
    newest = await gated_activations(session, capability, limit=1)
    commit = newest[0].commit_sha if newest else None
    return await owner_at(repository, settings, configured, capability, commit)


async def known(session: AsyncSession, capability: Capability, configured: str) -> frozenset[str]:
    """O2: the capability's assignment groups and the configured owner group."""
    groups = await session.scalars(
        select(db.AssignmentGroup.id).where(db.AssignmentGroup.capability == capability)
    )
    return frozenset(groups) | {configured}


async def owner_team(
    session: AsyncSession,
    repository: ContentRepository,
    settings: NotebookSettings,
    configured: str,
    capability: Capability,
    at: NotebookAt | None,
) -> OwnerTeamFacts:
    """The gate's owner facts of a version whose files at its commit are ``at``."""
    return OwnerTeamFacts(
        in_force=await in_force(session, repository, settings, configured, capability),
        declared=declared(at),
        known=await known(session, capability, configured),
    )


def recorded_group(owner: str, configured: str) -> str | None:
    """``approvals.approver_group_id`` of an owner approval: the owner in force when it is
    an assignment group (O2), empty for the configured owner group, which is none."""
    return None if owner == configured else owner


def approval_group(recorded: str | None, configured: str) -> str:
    """The team an approval was given for (the reverse of :func:`recorded_group`)."""
    return recorded or configured


__all__ = [
    "IN_FORCE_KINDS",
    "GatedActivation",
    "approval_group",
    "declared",
    "declared_at",
    "gated_activations",
    "in_force",
    "known",
    "manifest_path",
    "owner_at",
    "owner_team",
    "recorded_group",
]
