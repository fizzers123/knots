"""The breach register (ADR 0028 PD4): every breach, reported or not.

The register is a view over the ``data_breach`` tickets the caller reads **and** holds
``breach.register_read`` on (the DPO teams for their own controller's breaches with scope
``work``, ``auditor`` for every breach), with the assessment, the sign-off, the reporting
obligations and the notices. Never ``platform_admin`` (NFR-04): a caller without any right
on breaches gets 404, as for a hidden ticket.

**CID** (NFR-07). On a ``cid`` breach without need-to-know (``cid.reveal``), the title
and the mailing references read ``[CID masked]``, the reasons for a delay too, and the
free-text rationale is left out (``rationaleMd`` absent), in the list and in the export.

**Audit** (NFR-06). Every page read is one sensitive-read record (``breach_register.read``)
with the ids of the breaches it showed; every export one record
(``breach_register.exported``) with the format, the count, the ids and the SHA-256 of the
file. No value of a breach enters either.

**The data-subject clocks** (AN-059) are as the closure counts them
(``workflow.breach_obligations``): met at the first notice recorded as sent (``late`` when
that is after the due time), or ``notRequired`` with the decision, its ground, the revision
and the DPO who signed it off while the dispensation is in force; a clock not required is
never late. The list and the export carry it alike.

**The filters** (AN-060) run on the server, so a large register never loads in full: the
controller, open or closed, the state, the period of awareness, a regime decided as
applying, the rating of the current revision (or none) and reported or not are SQL
conditions of the scan; ``deadline`` (``overdue``: a deadline open past its due time;
``late``: the register's ``late``) is decided per breach from the entry itself, so the
clocks are computed once, by AN-059's rule, in batches with a bound per page. Every page,
filtered or not, is paged by the tickets' cursor; the audit record names the filters.

**The export** is JSON lines (one ``BreachRegisterExport`` per line) or CSV (a header row
with the same field names; lists and objects as canonical JSON in their cell; a cell
starting with ``=``, ``+``, ``-``, ``@``, a tab or a carriage return is prefixed with ``'``
so a spreadsheet never runs it).
"""

import csv
import hashlib
import io
from collections.abc import Sequence
from datetime import datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import ColumnElement, Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit import SensitiveResource, record_read
from vibesoar_api.authz.serializers import may_reveal_cid
from vibesoar_api.breaches import delay_reasons, records, rights, times
from vibesoar_api.breaches.obligations import breach_obligations
from vibesoar_api.breaches.records import Breach, canonical
from vibesoar_api.breaches.service import missing_parts
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.pagination import Position, decode_cursor, encode_cursor
from vibesoar_api.tickets.service import (
    LIST_MAX_BATCHES,
    SCAN_BATCH,
    Listing,
    LoadedTicket,
    position_of,
    scan_views,
)
from vibesoar_compliance import Catalog
from vibesoar_contracts.breaches import (
    BreachDeadlineFilter,
    BreachDeadlineSummary,
    BreachExportFormat,
    BreachNoticeSent,
    BreachObligationSummary,
    BreachRatingFilter,
    BreachRegisterEntry,
    BreachRegisterExport,
    BreachRegisterExportQuery,
    BreachRegisterMaskedField,
    BreachRegisterQuery,
    BreachSubmissionSummary,
    NoticeChannel,
)
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import (
    AssessmentStatus,
    Classification,
    ErrorCode,
    SortOrder,
    TicketSort,
    TicketType,
)
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import BreachAssessmentRevision as RevisionRow
from vibesoar_db.models import BreachRow
from vibesoar_db.models import ReportingObligation as ObligationRow
from vibesoar_db.models import ReportSubmission as SubmissionRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import CID_MASK, Action, TicketView, can

RESOURCE_ID: Final = "breach_register"
MEDIA_TYPES: Final = {
    BreachExportFormat.JSONL: "application/x-ndjson",
    BreachExportFormat.CSV: "text/csv",
}
EXPORT_MAX_BATCHES: Final = 100
"""An export examines at most this many batches of tickets (10 000 rows)."""
DEADLINE_BATCH: Final = 50
"""A page filtered by ``deadline`` computes the clocks of this many breaches at a time."""
DEADLINE_MAX_EXAMINED: Final = 500
"""...and examines at most this many breaches per page (then a cursor goes on)."""
_FORMULA_START: Final = ("=", "+", "-", "@", "\t", "\r")


def may_use_register(principal: Principal) -> bool:
    """Whether the caller holds ``breach.register_read`` at all (``rights.reads_register``:
    directly, or through the per-type work on ``data_breach`` after the floor)."""
    return rights.reads_register(principal)


def _latest_ratings() -> Select[str, str | None]:
    """Per breach, the ``riskRating`` of its current (latest) revision, ``NULL`` when unset."""
    latest = (
        select(RevisionRow.ticket_id, func.max(RevisionRow.revision).label("revision"))
        .group_by(RevisionRow.ticket_id)
        .subquery()
    )
    rating: ColumnElement[str | None] = func.jsonb_extract_path_text(
        RevisionRow.content, "riskRating"
    )
    return select(RevisionRow.ticket_id, rating.label("rating")).join(
        latest,
        (RevisionRow.ticket_id == latest.c.ticket_id) & (RevisionRow.revision == latest.c.revision),
    )


def _filters(query: BreachRegisterQuery) -> list[ColumnElement[bool]]:
    """The register's filters as SQL (AN-060), all but ``deadline`` (computed per breach)."""
    found: list[ColumnElement[bool]] = []
    if query.state is not None:
        found.append(TicketRow.state == query.state)
    if query.discovered_from is not None:
        found.append(TicketRow.discovered_at >= query.discovered_from)
    if query.discovered_to is not None:
        found.append(TicketRow.discovered_at < query.discovered_to)
    if query.regime_id is not None:
        status: ColumnElement[str | None] = func.jsonb_extract_path_text(
            ObligationRow.assessment, "status"
        )
        found.append(
            TicketRow.id.in_(
                select(ObligationRow.ticket_id).where(
                    ObligationRow.regime_id == query.regime_id,
                    status == AssessmentStatus.APPLIES.value,
                )
            )
        )
    if query.reported is not None:
        submitted = select(SubmissionRow.ticket_id)
        found.append(
            TicketRow.id.in_(submitted) if query.reported else TicketRow.id.not_in(submitted)
        )
    if query.risk_rating is not None:
        ratings = _latest_ratings().subquery()
        if query.risk_rating is BreachRatingFilter.NONE:
            rated = select(ratings.c.ticket_id).where(ratings.c.rating.is_not(None))
            found.append(TicketRow.id.not_in(rated))
        else:
            chosen = select(ratings.c.ticket_id).where(ratings.c.rating == query.risk_rating.value)
            found.append(TicketRow.id.in_(chosen))
    return found


def _listing(
    principal: Principal,
    controller_id: str | None,
    include_closed: bool,
    extra: Sequence[ColumnElement[bool]] = (),
) -> Listing:
    filters: list[ColumnElement[bool]] = [TicketRow.type == TicketType.DATA_BREACH]
    if controller_id is not None:
        filters.append(
            TicketRow.id.in_(
                select(BreachRow.ticket_id).where(BreachRow.controller_id == controller_id)
            )
        )
    if not include_closed:
        filters.append(TicketRow.state.not_in(workflow_for(TicketType.DATA_BREACH).closed_states))
    filters.extend(extra)

    def check(ticket: LoadedTicket, view: TicketView) -> bool:
        return view is TicketView.FULL and bool(
            can(principal, Action.BREACH_REGISTER_READ, ticket.resource)
        )

    return Listing(
        filters=tuple(filters), sort=TicketSort.CREATED_AT, order=SortOrder.DESC, check=check
    )


def deadline_matches(
    item: BreachRegisterEntry, wanted: BreachDeadlineFilter, now: datetime
) -> bool:
    """``overdue``: a deadline open past its due time (action needed now); ``late``: one
    the register marks ``late`` (open past due, or met after it; the audit list). A clock
    that needs no notice (``notRequired``, AN-059) is neither: the entry already computed
    it as the closure counts it, so this rule is never a second one."""
    for obligation in item.obligations:
        for deadline in obligation.deadlines:
            if deadline.not_required is not None:
                continue
            if wanted is BreachDeadlineFilter.LATE and deadline.late:
                return True
            if (
                wanted is BreachDeadlineFilter.OVERDUE
                and deadline.met_at is None
                and deadline.due_at is not None
                and deadline.due_at < now
            ):
                return True
    return False


async def _breaches(session: AsyncSession, tickets: Sequence[LoadedTicket]) -> list[Breach]:
    found: list[Breach] = []
    for ticket in tickets:
        record = await records.breach_row(session, ticket.model.id)
        if record is not None:
            found.append(Breach(ticket, record))
    return found


def _late(due: datetime | None, met: datetime | None, now: datetime) -> bool:
    if due is None:
        return False
    return (met if met is not None else now) > due


async def entry(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    catalog: Catalog,
    now: datetime,
) -> BreachRegisterEntry:
    model = breach.ticket.model
    masked = model.classification is Classification.CID and not may_reveal_cid(
        principal, breach.ticket.resource
    )
    current = await records.current_revision(session, breach.id)
    content = None if current is None else current.content
    sign_off = await records.signed_off(session, breach)
    signer = None if sign_off is None else sign_off.decisions.last_decided
    obligations: list[BreachObligationSummary] = []
    found = await breach_obligations(session, breach.ticket, catalog)
    given = {
        (s.regime.id, s.submission.rule_id): s
        for s in await delay_reasons.late_submissions(session, breach.id, found)
    }
    for doc, item in found:
        kinds = {r.id: r.kind for r in doc.regime.deadlines}
        reasons = {s.rule_id: s.delay_reason for s in item.submissions if s.delay_reason}
        for (regime_id, rule_id), late in given.items():
            covering = late.covering
            if regime_id == doc.id and covering is not None:
                reasons.setdefault(rule_id, covering.reason)
        unexplained = {r for (g, r), late in given.items() if g == doc.id and late.reason_missing}
        obligations.append(
            BreachObligationSummary(
                regime_id=doc.id,
                status=item.assessment.status,
                deadlines=[
                    BreachDeadlineSummary(
                        rule_id=d.rule_id,
                        kind=kinds.get(d.rule_id, d.kind),
                        due_at=d.due_at,
                        met_at=d.met_at,
                        late=d.not_required is None and _late(d.due_at, d.met_at, now),
                        delay_reason_missing=d.rule_id in unexplained,
                        not_required=d.not_required,
                        delay_reason=(
                            CID_MASK
                            if masked and reasons.get(d.rule_id)
                            else reasons.get(d.rule_id)
                        ),
                    )
                    for d in item.deadlines
                ],
                submissions=[
                    BreachSubmissionSummary(
                        rule_id=s.rule_id,
                        submitted_at=s.submitted_at,
                        authority_reference=s.authority_reference,
                    )
                    for s in item.submissions
                ],
            )
        )
    notices: list[BreachNoticeSent] = []
    for notice in await records.notices_of(session, breach.id):
        if (
            notice.sent_at is None
            or notice.sent_channel is None
            or notice.sent_recipient_count is None
            or notice.sent_mailing_reference is None
        ):
            continue
        notices.append(
            BreachNoticeSent(
                channel=NoticeChannel(notice.sent_channel),
                recipient_count=notice.sent_recipient_count,
                sent_at=notice.sent_at,
                mailing_reference=CID_MASK if masked else notice.sent_mailing_reference,
            )
        )
    missing = missing_parts(content)
    masked_fields: list[BreachRegisterMaskedField] = []
    if masked:
        masked_fields.append(BreachRegisterMaskedField.TITLE)
        if content is not None:
            masked_fields.append(BreachRegisterMaskedField.RATIONALE_MD)
        if any(d.delay_reason for o in obligations for d in o.deadlines):
            masked_fields.append(BreachRegisterMaskedField.OBLIGATIONS_DEADLINES_DELAY_REASON)
        if notices:
            masked_fields.append(BreachRegisterMaskedField.NOTICES_MAILING_REFERENCE)
    found_entry = BreachRegisterEntry(
        ticket_id=breach.id,
        controller_id=breach.record.controller_id,
        state=model.state,
        classification=model.classification,
        discovered_at=breach.ticket.row.discovered_at or model.created_at,
        created_at=model.created_at,
        closed_at=model.closed_at,
        breach_types=[] if content is None else content.breach_types,
        occurred_from=None if content is None else content.occurred_from,
        occurred_to=None if content is None else content.occurred_to,
        data_categories=[] if content is None else content.data_categories,
        subject_categories=[] if content is None else content.subject_categories,
        subjects_approx=None if content is None else content.subjects_approx,
        records_approx=None if content is None else content.records_approx,
        data_protected=None if content is None else content.data_protected,
        risk_rating=None if content is None else content.risk_rating,
        rationale_md=None if content is None or masked else content.rationale_md,
        signed_off_by=None if signer is None else signer.approver_id,
        signed_off_at=None if signer is None else signer.decided_at,
        obligations=obligations,
        notices=notices,
        documentation_complete=not missing,
        title=CID_MASK if masked else model.title,
        parent_id=model.parent_id,
        missing_parts=missing,
        masked_fields=masked_fields,
    )
    if times.dates_masked(principal, breach):
        return times.register_entry(principal, found_entry)
    return found_entry


def _refuse_hidden(principal: Principal) -> None:
    if not may_use_register(principal):
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found")


async def _entries(
    session: AsyncSession,
    principal: Principal,
    found: Sequence[LoadedTicket],
    catalog: Catalog,
    now: datetime,
) -> list[tuple[LoadedTicket, BreachRegisterEntry]]:
    built: list[tuple[LoadedTicket, BreachRegisterEntry]] = []
    for breach in await _breaches(session, found):
        built.append((breach.ticket, await entry(session, principal, breach, catalog, now)))
    return built


async def _deadline_page(
    session: AsyncSession,
    principal: Principal,
    listing: Listing,
    wanted: BreachDeadlineFilter,
    after: Position | None,
    limit: int,
    catalog: Catalog,
    now: datetime,
) -> tuple[list[BreachRegisterEntry], Position | None]:
    """A page of the breaches whose clocks match ``wanted``, computed per breach in batches
    of :data:`DEADLINE_BATCH`: at most :data:`DEADLINE_MAX_EXAMINED` breaches are examined
    per page; then the page ends with a cursor after the last one examined (a breach the
    caller reads), and the next page goes on from there."""
    kept: list[tuple[LoadedTicket, BreachRegisterEntry]] = []
    position = after
    examined = 0
    while True:
        found, following = await scan_views(
            session,
            principal,
            listing,
            now,
            after=position,
            limit=DEADLINE_BATCH,
            max_batches=LIST_MAX_BATCHES,
        )
        examined += len(found)
        for ticket, item in await _entries(session, principal, [t for t, _ in found], catalog, now):
            if deadline_matches(item, wanted, now):
                kept.append((ticket, item))
                if len(kept) > limit:
                    last, _ = kept[limit - 1]
                    return [i for _, i in kept[:limit]], position_of(last, listing)
        if following is None:
            return [i for _, i in kept], None
        position = following
        if examined >= DEADLINE_MAX_EXAMINED:
            return [i for _, i in kept], position


async def register_page(
    session: AsyncSession,
    principal: Principal,
    query: BreachRegisterQuery,
    catalog: Catalog,
    now: datetime,
    request: Request,
) -> Page[BreachRegisterEntry]:
    _refuse_hidden(principal)
    listing = _listing(principal, query.controller_id, query.include_closed, _filters(query))
    after = decode_cursor(query.cursor, listing.sort, listing.order)
    if query.deadline is None:
        found, following = await scan_views(
            session,
            principal,
            listing,
            now,
            after=after,
            limit=query.limit,
            max_batches=LIST_MAX_BATCHES,
        )
        built = await _entries(session, principal, [t for t, _ in found], catalog, now)
        items = [i for _, i in built]
    else:
        items, following = await _deadline_page(
            session, principal, listing, query.deadline, after, query.limit, catalog, now
        )
    await record_read(
        session,
        principal,
        SensitiveResource.BREACH_REGISTER,
        RESOURCE_ID,
        request=request,
        details={
            "count": len(items),
            "ticketIds": [i.ticket_id for i in items],
            "controllerId": query.controller_id,
            "includeClosed": query.include_closed,
            "filters": _filter_details(query),
        },
    )
    return Page[BreachRegisterEntry](
        items=items, next_cursor=None if following is None else encode_cursor(following)
    )


def _filter_details(query: BreachRegisterQuery) -> dict[str, JsonValue]:
    """The filters of a page read, for its audit record: enums, ids and times only."""
    dumped: dict[str, JsonValue] = query.model_dump(
        mode="json",
        by_alias=True,
        exclude_none=True,
        exclude={"controller_id", "include_closed", "cursor", "limit"},
    )
    return dumped


EXPORT_FIELDS: Final = tuple(
    (field.alias or name) for name, field in BreachRegisterExport.model_fields.items()
)


def _cell(value: JsonValue) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        cell = "true" if value else "false"
    elif isinstance(value, (list, dict)):
        cell = canonical(value)
    else:
        cell = str(value)
    return "'" + cell if cell.startswith(_FORMULA_START) else cell


def render_export(rows: Sequence[BreachRegisterExport], fmt: BreachExportFormat) -> str:
    dumped: list[dict[str, JsonValue]] = [r.model_dump(mode="json", by_alias=True) for r in rows]
    if fmt is BreachExportFormat.JSONL:
        return "".join(canonical(d) + "\n" for d in dumped)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(EXPORT_FIELDS)
    for d in dumped:
        writer.writerow([_cell(d.get(name)) for name in EXPORT_FIELDS])
    return buffer.getvalue()


async def export(
    session: AsyncSession,
    principal: Principal,
    query: BreachRegisterExportQuery,
    catalog: Catalog,
    now: datetime,
    request: Request,
) -> tuple[str, str]:
    """The file and its media type, after its one audit record."""
    _refuse_hidden(principal)
    listing = _listing(principal, query.controller_id, include_closed=True)
    rows_in_scope = await session.scalar(
        select(func.count()).select_from(TicketRow).where(*listing.filters)
    )
    if (rows_in_scope or 0) > EXPORT_MAX_BATCHES * SCAN_BATCH:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The register is too large for one export: export per controller",
            {"reason": "export_too_large"},
        )
    found, _ = await scan_views(session, principal, listing, now)
    breaches = await _breaches(session, [t for t, _ in found])
    entries = [await entry(session, principal, b, catalog, now) for b in breaches]
    rows = [
        BreachRegisterExport.model_validate(
            e.model_dump(include=set(BreachRegisterExport.model_fields))
        )
        for e in entries
    ]
    body = render_export(rows, query.format)
    sha = hashlib.sha256(body.encode()).hexdigest()
    await record_read(
        session,
        principal,
        SensitiveResource.BREACH_REGISTER,
        RESOURCE_ID,
        request=request,
        verb="exported",
        details={
            "format": query.format.value,
            "count": len(rows),
            "ticketIds": [r.ticket_id for r in rows],
            "controllerId": query.controller_id,
            "sha256": sha,
        },
    )
    return body, MEDIA_TYPES[query.format]
