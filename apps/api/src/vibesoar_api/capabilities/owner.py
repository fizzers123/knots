"""The owner team of a capability on its page (ADR 0024 O8, FT-011). Read only.

One resolver: the owner in force is the gate's (``vibesoar_api.notebooks.owners``): the
``capability.yaml`` of the capability's newest gated activation (``gated_activations``,
``owner_at``, the two halves of ``owners.in_force``), never a second reading of it.

- **In force**: the newest gated activation's owner, shown with the activation that put
  it there (the oldest of the newest run of activations with that owner): the shipped
  release, a baseline, or the promotion with its version, date, promoter and the owner
  approvals of the promoted version. ``team`` is ``null`` when the file cannot be read
  (``owner_team_missing``); ``known`` is false for a group outside O2
  (``owner_team_unknown``).
- **Pending** (O5): the head of the content branch declares another ``ownerGroupId``
  (``owners.declared_at``). It comes into force with the next promoted request notebook
  of the capability, approved by the owner in force. A repository that cannot be read
  shows no pending owner, never an error: the rest of the page stays.
- **History**: each change of the owner in force, newest first, from the newest
  :data:`SCANNED` gated activations.

Team names are the assignment groups' (the directory), the configured owner group has
none. Ids, versions and times only: no record value, no member list.
"""

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from knots.repository import ContentRepository, RepositoryError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks import owners
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import SEPARATOR
from vibesoar_contracts.connector_content import ConnectorActivationKind
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, Capability
from vibesoar_contracts.notebooks import (
    MAX_OWNER_APPROVERS,
    MAX_OWNER_HISTORY,
    CapabilityOwner,
    CapabilityOwnerChange,
    CapabilityOwnerTeam,
    CapabilityPendingOwner,
)
from vibesoar_db import models as db

SCANNED: Final = 500
"""Gated activations read for the history, newest first."""
_UNREAD: Final = object()


@dataclass(frozen=True)
class Directory:
    """The assignment groups (id to name and capability) and the configured owner group."""

    groups: dict[str, tuple[str, Capability]]
    configured: str

    def team(self, group_id: str, capability: Capability) -> CapabilityOwnerTeam:
        found = self.groups.get(group_id)
        known = group_id == self.configured or (found is not None and found[1] is capability)
        return CapabilityOwnerTeam(
            group_id=group_id, name=None if found is None else found[0], known=known
        )


async def directory(session: AsyncSession, configured: str) -> Directory:
    rows = await session.execute(
        select(db.AssignmentGroup.id, db.AssignmentGroup.name, db.AssignmentGroup.capability)
    )
    return Directory(
        groups={str(i): (str(n), Capability(c)) for i, n, c in rows.tuples()},
        configured=configured,
    )


async def _approvers(
    session: AsyncSession, activations: Sequence[owners.GatedActivation]
) -> dict[str, list[str]]:
    """The owner approvals of each promoted or upgraded version (by version id)."""
    ids = sorted(
        {str(a.version_id) for a in activations if a.kind is not ConnectorActivationKind.BASELINE}
    )
    if not ids:
        return {}
    rows = await session.execute(
        select(db.Approval.subject_id, db.Approval.approver_id)
        .where(
            db.Approval.subject_type == ApprovalSubjectType.CONNECTOR_VERSION,
            db.Approval.subject_id.in_(ids),
            db.Approval.decision == ApprovalDecision.APPROVE,
            db.Approval.decided_at.is_not(None),
            db.Approval.approver_id.is_not(None),
        )
        .order_by(db.Approval.decided_at, db.Approval.id)
    )
    found: dict[str, list[str]] = {}
    for subject, approver in rows.tuples():
        listed = found.setdefault(subject, [])
        if approver is not None and approver not in listed and len(listed) < MAX_OWNER_APPROVERS:
            listed.append(approver)
    return found


def _notebook_stem(activation: owners.GatedActivation) -> str:
    """The notebook's stem: the activation's connector id after ``gated_activations``'
    prefix."""
    return activation.connector_id.partition(SEPARATOR)[2]


def _change(
    activation: owners.GatedActivation | None,
    owner: str | None,
    capability: Capability,
    names: Directory,
    approvers: dict[str, list[str]],
) -> CapabilityOwnerChange:
    team = None if owner is None else names.team(owner, capability)
    if activation is None:
        return CapabilityOwnerChange(team=team)
    stem = _notebook_stem(activation)
    baseline = activation.kind is ConnectorActivationKind.BASELINE
    return CapabilityOwnerChange(
        team=team,
        kind=activation.kind,
        notebook_id=f"{capability.value}/{stem}",
        version=activation.version,
        commit_sha=None if baseline else activation.commit_sha,
        activated_at=activation.activated_at,
        activated_by=activation.activated_by,
        approver_ids=[] if baseline else approvers.get(str(activation.version_id), []),
    )


async def _pending(
    repository: ContentRepository,
    capability: Capability,
    in_force: str | None,
    names: Directory,
) -> CapabilityPendingOwner | None:
    try:
        head = await asyncio.to_thread(repository.head)
    except RepositoryError:
        return None
    declared = await owners.declared_at(repository, capability, head)
    if declared is None or declared == in_force:
        return None
    return CapabilityPendingOwner(team=names.team(declared, capability), commit_sha=head)


async def capability_owner(
    session: AsyncSession,
    repository: ContentRepository,
    settings: NotebookSettings,
    configured: str,
    capability: Capability,
) -> CapabilityOwner:
    """The owner section of the capability page (see the module). The history is made of
    runs of one owner, newest first: each run's oldest activation is the change."""
    names = await directory(session, configured)
    activations = await owners.gated_activations(session, capability, limit=SCANNED + 1)
    truncated = len(activations) > SCANNED
    activations = activations[:SCANNED]
    by_commit: dict[str | None, str | None] = {}

    async def owner_of(activation: owners.GatedActivation | None) -> str | None:
        commit = None if activation is None else activation.commit_sha
        if commit not in by_commit:
            by_commit[commit] = await owners.owner_at(
                repository, settings, configured, capability, commit
            )
        return by_commit[commit]

    approvers = await _approvers(session, activations)
    runs: list[tuple[str | None, owners.GatedActivation | None]] = []
    previous: object = _UNREAD
    scanned: list[owners.GatedActivation | None] = [*activations] or [None]
    for activation in scanned:
        owner = await owner_of(activation)
        if owner == previous:
            runs[-1] = (owner, activation)
        else:
            runs.append((owner, activation))
        previous = owner
    complete = not truncated and len(runs) <= MAX_OWNER_HISTORY
    history = [
        _change(activation, owner, capability, names, approvers)
        for owner, activation in runs[:MAX_OWNER_HISTORY]
    ]
    current = runs[0][0]
    return CapabilityOwner(
        in_force=history[0],
        pending=await _pending(repository, capability, current, names),
        history=history,
        history_truncated=not complete,
    )


__all__ = ["SCANNED", "Directory", "capability_owner", "directory"]
