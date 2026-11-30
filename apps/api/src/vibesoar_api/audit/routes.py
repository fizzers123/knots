"""Auditor endpoints: search, export and verify. There is no way to change a record.

Only the ``auditor`` role may use them (NFR-04, NFR-06). Every call, allowed or denied, is
itself audited as a read of the audit log. The role check is local until the policy
module (VS-011) provides one.
"""

import asyncio
import socket
from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import JsonValue
from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit.convert import record_from_chained, report_from_result
from vibesoar_api.audit.reads import record_read
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.errors import error_response
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.kernel.routes import CONTRACT
from vibesoar_audit.chain import ChainVerifier, Outcome
from vibesoar_audit.export import ExportFormat, render
from vibesoar_audit.filters import ExportFilter
from vibesoar_audit.reads import SensitiveResource
from vibesoar_audit.settings import AuditSettings
from vibesoar_audit.writer import to_chained, to_checked
from vibesoar_contracts.audit import AuditExportQuery, AuditQuery, AuditRecord, VerifyReport
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import AuditRecord as AuditRow

router = APIRouter(prefix=API_PREFIX, tags=[CONTRACT["searchAuditRecords"].tag])

NEXT_SEQ_HEADER = "X-Audit-Next-Seq"
EXPORT_MAX_BYTES = 8 * 1024 * 1024
"""One export response stays below this size; the next page starts at ``X-Audit-Next-Seq``."""
VERIFY_CHUNK = 2000
MEDIA_TYPES = {ExportFormat.JSONL: "application/x-ndjson", ExportFormat.SYSLOG: "text/plain"}
ERRORS: dict[int | str, dict[str, str]] = {
    401: {"description": "Not authenticated"},
    403: {"description": "Caller is not an auditor"},
}

SessionDep = Annotated[AsyncSession, Depends(get_session, scope="function")]
PrincipalDep = Annotated[Principal, Depends(get_principal)]


async def _deny_unless_auditor(
    session: AsyncSession, principal: Principal, request: Request, verb: str
) -> JSONResponse | None:
    if Role.AUDITOR in principal.roles:
        return None
    await record_read(
        session,
        principal,
        SensitiveResource.AUDIT_LOG,
        "audit_log",
        request=request,
        verb=verb,
        outcome=Outcome.DENIED,
    )
    return error_response(403, ErrorCode.FORBIDDEN, "Only auditors may read the audit log")


def _search_statement(query: AuditQuery) -> Select[AuditRow]:
    stmt = select(AuditRow).order_by(AuditRow.seq.desc()).limit(query.limit + 1)
    if query.actor_id is not None:
        stmt = stmt.where(AuditRow.actor_id == query.actor_id)
    if query.action is not None:
        stmt = stmt.where(AuditRow.action == query.action)
    if query.resource is not None:
        stmt = stmt.where(AuditRow.resource == query.resource)
    if query.resource_prefix is not None:
        stmt = stmt.where(AuditRow.resource.startswith(query.resource_prefix, autoescape=True))
    if query.outcome is not None:
        stmt = stmt.where(AuditRow.outcome == query.outcome.value)
    if query.since is not None:
        stmt = stmt.where(AuditRow.at >= query.since)
    if query.until is not None:
        stmt = stmt.where(AuditRow.at < query.until)
    if query.cursor is not None:
        stmt = stmt.where(AuditRow.seq < int(query.cursor))
    return stmt


def _render_capped(
    rows: Sequence[AuditRow], fmt: ExportFormat, hostname: str, limit: int
) -> tuple[list[str], int | None]:
    """Render up to ``limit`` records and at most ``EXPORT_MAX_BYTES``; return the next seq."""
    lines: list[str] = []
    size = 0
    for index, row in enumerate(rows):
        if index >= limit:
            return lines, row.seq
        line = render(to_chained(row), fmt, hostname=hostname)
        size += len(line.encode("utf-8")) + 1
        if size > EXPORT_MAX_BYTES and lines:
            return lines, row.seq
        lines.append(line)
    return lines, None


def _filters(query: AuditQuery) -> dict[str, JsonValue]:
    dumped = query.model_dump(mode="json", exclude_none=True, exclude={"cursor", "limit"})
    return {"filters": dumped}


@router.get(
    CONTRACT["searchAuditRecords"].path,
    operation_id="searchAuditRecords",
    summary=CONTRACT["searchAuditRecords"].summary,
    response_model=Page[AuditRecord],
    responses=ERRORS,
)
async def search_records(
    query: Annotated[AuditQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[AuditRecord] | JSONResponse:
    if denied := await _deny_unless_auditor(session, principal, request, "searched"):
        return denied
    rows: Sequence[AuditRow] = (await session.scalars(_search_statement(query))).all()
    items = [record_from_chained(to_chained(row)) for row in rows[: query.limit]]
    next_cursor = str(items[-1].seq) if len(rows) > query.limit else None
    await record_read(
        session,
        principal,
        SensitiveResource.AUDIT_LOG,
        "audit_log",
        request=request,
        verb="searched",
        details=_filters(query),
    )
    page = Page[AuditRecord](items=items, next_cursor=next_cursor)
    await session.commit()
    return page


@router.get(
    CONTRACT["exportAuditRecords"].path,
    operation_id="exportAuditRecords",
    summary=CONTRACT["exportAuditRecords"].summary,
    response_class=Response,
    responses={
        200: {
            "description": f"Records, one per line. `{NEXT_SEQ_HEADER}` is set if more follow.",
            "content": {"application/x-ndjson": {}, "text/plain": {}},
        },
        **ERRORS,
    },
)
async def export_records(
    query: Annotated[AuditExportQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
) -> Response:
    if denied := await _deny_unless_auditor(session, principal, request, "exported"):
        return denied
    filter_ = ExportFilter.from_query(query)
    stmt = select(AuditRow).where(AuditRow.seq >= query.from_seq).order_by(AuditRow.seq)
    if query.to_seq is not None:
        stmt = stmt.where(AuditRow.seq <= query.to_seq)
    stmt = filter_.where(stmt)
    rows = (await session.scalars(stmt.limit(query.limit + 1))).all()
    hostname = AuditSettings().syslog_hostname or socket.gethostname()
    lines, next_seq = await asyncio.to_thread(
        _render_capped, rows, query.format, hostname, query.limit
    )
    headers: dict[str, str] = {}
    if next_seq is not None:
        headers[NEXT_SEQ_HEADER] = str(next_seq)
    await record_read(
        session,
        principal,
        SensitiveResource.AUDIT_LOG,
        "audit_log",
        request=request,
        verb="exported",
        details={
            "export": query.model_dump(mode="json", exclude_none=True),
            "filter": filter_.to_json(),
            "count": len(lines),
        },
    )
    body = "".join(line + "\n" for line in lines)
    await session.commit()
    return Response(body, media_type=MEDIA_TYPES[query.format], headers=headers)


async def _feed_off_the_event_loop(verifier: ChainVerifier, rows: Sequence[AuditRow]) -> bool:
    """Feed one chunk to the verifier in a thread: hashing is CPU work and stays off the
    event loop."""
    return await asyncio.to_thread(verifier.feed, [to_checked(row) for row in rows])


@router.get(
    CONTRACT["verifyAuditChain"].path,
    operation_id="verifyAuditChain",
    summary=CONTRACT["verifyAuditChain"].summary,
    response_model=VerifyReport,
    responses=ERRORS,
)
async def verify_chain(
    request: Request, session: SessionDep, principal: PrincipalDep
) -> VerifyReport | JSONResponse:
    if denied := await _deny_unless_auditor(session, principal, request, "verified"):
        return denied
    verifier = ChainVerifier(AuditSettings().chain_id)
    after = 0
    while True:
        stmt = select(AuditRow).where(AuditRow.seq > after).order_by(AuditRow.seq)
        rows = (await session.scalars(stmt.limit(VERIFY_CHUNK))).all()
        if not rows:
            break
        intact = await _feed_off_the_event_loop(verifier, rows)
        after = rows[-1].seq
        session.expunge_all()
        if not intact or len(rows) < VERIFY_CHUNK:
            break
    report = report_from_result(verifier.result())
    await record_read(
        session,
        principal,
        SensitiveResource.AUDIT_LOG,
        "audit_log",
        request=request,
        verb="verified",
        details={"ok": report.ok, "checked": report.checked},
    )
    await session.commit()
    return report
