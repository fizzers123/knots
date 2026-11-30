"""Reading the evidence and the point in time, each read audited (G10, NFR-06).

Every answered call queues **one** outbox event that only the audit writer consumes
(``activity_processed_at`` set, as ``vibesoar_audit.reads.read_event`` does): one audit
record, no activity entry, because nothing changed. The payload is what was asked and on
which basis, never what was answered. Refusals write nothing, as in the rest of the
configuration API.
"""

from datetime import UTC, datetime

from fastapi import Request
from knots.repository import ContentRepository
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit.reads import client_ip
from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.config_evidence import as_of as point_in_time
from vibesoar_api.config_evidence import bundle, rules
from vibesoar_api.config_evidence.rules import EvidenceBasis
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_audit.chain import Outcome, normalize_ip
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_contracts.config import (
    ConfigAsOf,
    ConfigAsOfQuery,
    ConfigDomainId,
    ConfigEvidence,
    ConfigEvidenceExportFormat,
)
from vibesoar_db import models as db

AUDIT_EVIDENCE_READ = "config.evidence_read"
"""One read of a version's evidence bundle (``getConfigEvidence``, ``exportConfigEvidence``)."""
AUDIT_AS_OF_READ = "config.as_of_read"
"""One point-in-time question (``getConfigAsOf``)."""


def _source_ip(request: Request | None) -> str | None:
    try:
        return normalize_ip(client_ip(request))
    except ValueError:
        return None


async def _audit(
    session: AsyncSession,
    principal: Principal,
    request: Request | None,
    *,
    event_type: str,
    aggregate_type: str,
    aggregate_id: str,
    payload: dict[str, JsonValue],
) -> None:
    await ensure_caller(session, principal)
    meta: dict[str, JsonValue] = {"outcome": Outcome.SUCCESS.value}
    ip = _source_ip(request)
    if ip is not None:
        meta["sourceIp"] = ip
    session.add(
        db.OutboxEvent(
            event_type=event_type,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            actor_id=principal.user_id,
            payload={**payload, AUDIT_META_KEY: meta},
            activity_processed_at=datetime.now(UTC),
        )
    )
    await session.flush()


async def read_evidence(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    repository: ContentRepository,
    now: datetime,
    request: Request | None,
    export: ConfigEvidenceExportFormat | None = None,
) -> tuple[ConfigEvidence, EvidenceBasis]:
    """The bundle for an auditor or a platform admin, audited as one read."""
    basis = rules.reader(principal)
    found = await bundle.evidence(
        session, principal, basis, settings, domain, number, repository, now
    )
    await _audit(
        session,
        principal,
        request,
        event_type=AUDIT_EVIDENCE_READ,
        aggregate_type="config_version",
        aggregate_id=f"{domain.value}:{number}",
        payload={
            "domain": domain.value,
            "version": number,
            "compiledSha256": found.version.compiled_sha256,
            "basis": basis.value,
            "format": "api" if export is None else export.value,
            "withReadCounts": rules.with_read_counts(basis),
        },
    )
    return found, basis


async def read_as_of(
    session: AsyncSession,
    principal: Principal,
    domain: ConfigDomainId,
    query: ConfigAsOfQuery,
    now: datetime,
    request: Request | None,
) -> ConfigAsOf:
    """The version in force at ``query.at``; with a person and a work item (auditors
    only) whether they could act on it then. Audited as one read."""
    basis = rules.reader(principal)
    if query.user_id is not None:
        rules.require_auditor(basis)
    answer = await point_in_time.as_of(session, principal, domain, query, now)
    await _audit(
        session,
        principal,
        request,
        event_type=AUDIT_AS_OF_READ,
        aggregate_type="config_domain",
        aggregate_id=domain.value,
        payload={
            "domain": domain.value,
            "at": query.at.isoformat(),
            "version": answer.version,
            "basis": basis.value,
            "subjectUserId": query.user_id,
            "probedTicketId": query.ticket_id,
            "action": query.action,
        },
    )
    return answer
