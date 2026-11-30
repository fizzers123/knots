"""KNOTS Simple Phishing Triage at the intake (SM-014, ADR 0016).

Every reported mail the intake stores (``reported_mail`` of the "Report phishing"
source, from the mailbox or handed over by the portal) gets a ``phishing_triage``
decision request about ``signal:<id>``, in the transaction that stores the signal. The
decision flow (``flows/simple-phishing-triage``) decides it in the worker, usually within
seconds (S5); the point is fail closed, so without a promoted flow the verdict is
``unknown``.

**The context is KNOTS' own data**, built here (``build_context``), and holds entity
references and catalog values only, never the subject line, a file name, a URL path or
the reporter's text (attacker-controlled, NFR-07):

- ``authResults``: SPF, DKIM and DMARC as the mail gateway recorded them. A value
  outside the known results drops the whole object, so the flow fails closed.
- ``sender`` and, when the entity graph knows the domain at ``internal``,
  ``senderReputation`` (its threat intelligence ``labels`` and ``confidence``).
- ``urls``: the link domains (at most :data:`MAX_URLS`) with their labels.
- ``attachments``: the file reference, the extension and the ``sandboxVerdict`` a
  sandbox recorded on the file entity, when there is one.
- ``campaign``: other reports of the same mail (Message-ID) or attachment in the last
  :data:`CAMPAIGN_WINDOW` (``otherReports``, ``otherReporters``), counts only.

Only the live intake requests triage (``correlate``); the simulator's history and canary
signals (``testing``) do not. A failure here never blocks the signal: the request is in a
savepoint, and a report without a verdict is simply triaged by a person.

**The activity note** (:func:`write_notes`, task ``vibesoar.signals.phishing_triage_notes``):
once a verdict is recorded and the report belongs to a work item (its security report or
the incident it joined), one ``phishing_triage.noted`` outbox event on that work item
gives one system note and one audit record: "KNOTS triaged the reported mail as
malicious, flow simple-phishing-triage v1 via KNOTS Simple Phishing Triage". The event id
derives from the decision id, so each verdict is noted at most once.

**A verdict never acts.** It pre-fills the analyst's triage; only an automation rule may
start a playbook, under the rules of ``vibesoar_worker.flows.automations`` (unchanged).
"""

import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Final
from urllib.parse import urlsplit

import structlog
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.decisions import Decision, DecisionStatus, FallbackReason
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.signals import Signal, SignalKind
from vibesoar_db import models as db
from vibesoar_worker.signals import store
from vibesoar_worker.signals.normalisers.base import domain_ref, file_ref, message_ref

log = structlog.get_logger("vibesoar.signals.phishing_triage")

POINT: Final = DecisionPoint.PHISHING_TRIAGE
SOURCE_ID: Final = "report-phishing"
CHECKS: Final = ("spf", "dkim", "dmarc")
RESULTS: Final = frozenset(
    {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}
)
SANDBOX_VERDICTS: Final = frozenset({"malicious", "suspicious", "clean"})
MAX_URLS: Final = 20
MAX_ATTACHMENTS: Final = 20
MAX_LABELS: Final = 10
CAMPAIGN_WINDOW: Final = timedelta(days=7)
MAX_CAMPAIGN: Final = 500
_LABEL = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_EXTENSION = re.compile(r"^[a-z0-9]{1,10}$")

NOTE_EVENT: Final = "phishing_triage.noted"
NOTE_WINDOW: Final = timedelta(minutes=30)
"""How long after the verdict a report that joins a work item still gets its note."""
NOTE_BATCH: Final = 200
NOTE_NAMESPACE: Final = uuid.UUID("0b8f3d52-6a41-4c1e-9d27-5e0a7c3b9f14")
VIA: Final = "phishing-triage"
VIA_LABEL: Final = "KNOTS Simple Phishing Triage"
REASONS: Final = {
    FallbackReason.NO_FLOW: "fail closed, no flow in PROD",
    FallbackReason.AMBIGUOUS_FLOWS: "fail closed, more than one flow in PROD",
    FallbackReason.RUN_FAILED: "fail closed, the flow run failed",
    FallbackReason.NO_RECORD: "fail closed, the flow gave no verdict",
    FallbackReason.RECORD_REJECTED: "fail closed, the flow's verdict was rejected",
    FallbackReason.SKIPPED: "fail closed, the flow skipped the mail",
}


class _Lenient(BaseModel):
    """The raw report, read leniently: the normaliser validated it already."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class _Attachment(_Lenient):
    name: str = Field(default="", max_length=260)
    sha256: str | None = Field(default=None, max_length=64)


class _Original(_Lenient):
    sender: str = Field(default="", alias="from", max_length=320)
    urls: list[str] = Field(default_factory=list, max_length=200)
    attachments: list[_Attachment] = Field(default_factory=list, max_length=50)
    auth_results: dict[str, str] | None = Field(default=None, alias="authResults")


class _Report(_Lenient):
    message_id: str = Field(default="", alias="messageId", max_length=500)
    original: _Original = Field(default_factory=_Original)


def _report(payload: Mapping[str, JsonValue]) -> _Report | None:
    try:
        return _Report.model_validate(dict(payload))
    except ValidationError:
        return None


def authentication(raw: Mapping[str, str] | None) -> dict[str, JsonValue] | None:
    """SPF, DKIM and DMARC, or ``None`` when one is missing or not a known result."""
    if raw is None:
        return None
    lowered = {k.lower(): v.strip().lower() for k, v in raw.items()}
    if not all(lowered.get(check) in RESULTS for check in CHECKS):
        return None
    return {check: lowered[check] for check in CHECKS}


def extension(name: str) -> str | None:
    """The last suffix of a file name, lower case, if it is a plain extension."""
    stem, dot, suffix = name.strip().rpartition(".")
    lowered = suffix.lower()
    return lowered if dot and stem and _EXTENSION.match(lowered) else None


def url_domain(url: str) -> str | None:
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return None
    return domain_ref(host) if host else None


def _labels(attributes: Mapping[str, object]) -> list[JsonValue]:
    raw = attributes.get("labels")
    if not isinstance(raw, list):
        return []
    found = sorted({v for v in raw if isinstance(v, str) and _LABEL.match(v)})
    return list(found[:MAX_LABELS])


def _internal(attributes: Mapping[str, object]) -> bool:
    return attributes.get("classification", "internal") == "internal"


async def _entities(session: AsyncSession, ids: Sequence[str]) -> dict[str, db.Entity]:
    wanted = sorted(set(ids))
    if not wanted:
        return {}
    rows = await session.scalars(select(db.Entity).where(db.Entity.id.in_(wanted)))
    return {e.id: e for e in rows if _internal(e.attributes)}


async def campaign(
    session: AsyncSession, signal: Signal, refs: Sequence[str], now: datetime
) -> dict[str, JsonValue]:
    """Other reported mails of the same Message-ID or attachment in the window: how many,
    and from how many reporters (counts only)."""
    if not refs:
        return {"otherReports": 0, "otherReporters": 0}
    rows = await session.scalars(
        select(db.Signal.entity_refs)
        .where(
            db.Signal.kind == SignalKind.REPORTED_MAIL,
            db.Signal.id != uuid.UUID(signal.id),
            db.Signal.testing.is_(False),
            db.Signal.received_at >= now - CAMPAIGN_WINDOW,
            or_(*(db.Signal.entity_refs.contains([ref]) for ref in refs)),
        )
        .limit(MAX_CAMPAIGN)
    )
    reporters: set[str] = set()
    reports = 0
    for entity_refs in rows:
        reports += 1
        reporters.update(r for r in entity_refs if isinstance(r, str) and r.startswith("user:"))
    own = {r for r in signal.entity_refs if r.startswith("user:")}
    return {"otherReports": reports, "otherReporters": len(reporters - own)}


async def build_context(
    session: AsyncSession, signal: Signal, payload: Mapping[str, JsonValue], now: datetime
) -> dict[str, JsonValue]:
    """The decision context of one reported mail (module docstring)."""
    report = _report(payload) or _Report()
    original = report.original
    context: dict[str, JsonValue] = {}
    mail = message_ref(report.message_id)
    if mail is not None:
        context["mail"] = mail
    reporter = next((r for r in signal.entity_refs if r.startswith("user:")), None)
    if reporter is not None:
        context["reportedBy"] = reporter
    auth = authentication(original.auth_results)
    if auth is not None:
        context["authResults"] = auth
    sender = domain_ref(original.sender)
    links = list(dict.fromkeys(d for d in map(url_domain, original.urls) if d))[:MAX_URLS]
    files = [(file_ref(a.sha256), extension(a.name)) for a in original.attachments]
    files = files[:MAX_ATTACHMENTS]
    known = await _entities(
        session, [*([sender] if sender else []), *links, *(f for f, _ in files if f)]
    )
    if sender is not None:
        context["sender"] = sender
        entity = known.get(sender)
        if entity is not None:
            confidence = entity.attributes.get("confidence")
            context["senderReputation"] = {
                "labels": _labels(entity.attributes),
                "confidence": confidence
                if isinstance(confidence, int) and not isinstance(confidence, bool)
                else 0,
            }
    context["urls"] = [
        {"domain": d, "labels": _labels(known[d].attributes) if d in known else []} for d in links
    ]
    attachments: list[JsonValue] = []
    for ref, suffix in files:
        entry: dict[str, JsonValue] = {}
        if ref is not None:
            entry["file"] = ref
            verdict = known[ref].attributes.get("verdict") if ref in known else None
            if isinstance(verdict, str) and verdict in SANDBOX_VERDICTS:
                entry["sandboxVerdict"] = verdict
        if suffix is not None:
            entry["extension"] = suffix
        attachments.append(entry)
    context["attachments"] = attachments
    refs = [r for r in (mail, *(f for f, _ in files)) if r]
    context["campaign"] = await campaign(session, signal, refs, now)
    return context


def wanted(signal: Signal) -> bool:
    """Live reported mails only: canary (``testing``) signals get no triage decision."""
    return (
        signal.source_id == SOURCE_ID
        and signal.kind is SignalKind.REPORTED_MAIL
        and not signal.testing
    )


async def request_triage(
    session: AsyncSession,
    stored: Sequence[tuple[Signal, ConnectorEvent]],
    now: datetime,
) -> int:
    """Request a verdict for each stored reported mail, in the caller's transaction.
    Returns how many were requested; a failure requests none and is logged (class only):
    it never blocks the signal, and a person triages it. ``flows.decisions`` is imported
    here because the flows package imports the intake."""
    from vibesoar_worker.flows import decisions

    mails = [(s, e) for s, e in stored if wanted(s)]
    if not mails:
        return 0
    try:
        async with session.begin_nested():
            for signal, event in mails:
                context = await build_context(session, signal, event.payload, now)
                await decisions.request(session, POINT, f"signal:{signal.id}", context, now=now)
    except Exception as error:
        log.error("phishing triage not requested", error=type(error).__name__, count=len(mails))
        return 0
    return len(mails)


async def defer() -> None:
    """Queue the decision task after the commit (best effort; the sweep is the backstop)."""
    from vibesoar_worker.flows import decisions

    await decisions.defer(POINT)


def note_event_id(decision_id: str) -> uuid.UUID:
    return uuid.uuid5(NOTE_NAMESPACE, decision_id)


def note_object(decision: Decision) -> str | None:
    """``malicious, flow simple-phishing-triage v1`` (or the fail closed reason)."""
    record = decision.verdict
    if record is None:
        return None
    if decision.decided_by is not None:
        ref = decision.decided_by
        return f"{record.verdict.value}, flow {ref.flow_id} v{ref.version}"
    reason = REASONS.get(decision.fallback_reason or FallbackReason.NO_FLOW, "fail closed")
    return f"{record.verdict.value}, {reason}"


def _signal_id(subject: str) -> uuid.UUID | None:
    kind, _, key = subject.partition(":")
    if kind != "signal":
        return None
    try:
        return uuid.UUID(key)
    except ValueError:
        return None


async def write_notes(sessions: async_sessionmaker[AsyncSession], now: datetime) -> int:
    """One ``phishing_triage.noted`` event per recorded verdict whose report belongs to a
    work item (module docstring). Returns how many it wrote."""
    from vibesoar_worker.flows import decisions

    written = 0
    async with sessions() as session, session.begin():
        await store.scope(session)
        rows = list(
            await session.scalars(
                select(db.Decision)
                .where(
                    db.Decision.point == POINT,
                    db.Decision.testing.is_(False),
                    db.Decision.status.in_([DecisionStatus.DECIDED, DecisionStatus.FALLBACK]),
                    db.Decision.decided_at >= now - NOTE_WINDOW,
                )
                .order_by(db.Decision.decided_at, db.Decision.id)
                .limit(NOTE_BATCH)
            )
        )
        events = {note_event_id(str(r.id)): r for r in rows}
        done = set(
            await session.scalars(
                select(db.OutboxEvent.event_id).where(db.OutboxEvent.event_id.in_(list(events)))
            )
        )
        for event_id, row in events.items():
            if event_id in done:
                continue
            signal_id = _signal_id(row.subject)
            signal = await session.get(db.Signal, signal_id) if signal_id is not None else None
            if signal is None or signal.ticket_id is None:
                continue
            try:
                decision = decisions.decision_of(row)
            except ValidationError:
                continue
            what = note_object(decision)
            if what is None:
                continue
            mail = next(
                (r for r in signal.entity_refs if isinstance(r, str) and r.startswith("mail:")),
                None,
            )
            payload: dict[str, JsonValue] = {
                "ticketId": signal.ticket_id,
                "verb": "triaged the reported mail as",
                "object": what,
                "via": VIA,
                "viaLabel": VIA_LABEL,
                "decisionId": str(row.id),
                "signalId": str(signal.id),
                "status": decision.status.value,
                "verdict": decision.verdict.verdict.value if decision.verdict else None,
                "flowId": row.flow_id,
                "version": row.flow_version,
                "fallbackReason": row.fallback_reason.value if row.fallback_reason else None,
            }
            if mail is not None:
                payload["entityRef"] = mail
            await session.execute(
                insert(db.OutboxEvent)
                .values(
                    event_id=event_id,
                    event_type=NOTE_EVENT,
                    aggregate_type="ticket",
                    aggregate_id=signal.ticket_id,
                    actor_id=None,
                    payload=payload,
                    occurred_at=now,
                )
                .on_conflict_do_nothing(index_elements=[db.OutboxEvent.event_id])
            )
            written += 1
    if written:
        log.info("phishing triage noted", count=written)
    return written
