"""Admin → Layers: the reads (counts only) and the activation life cycle of an external
layer backend (ADR 0019 sections 5 and 10, LAYERS L14, LG11, BD-001).

**Reads** (``layers.read``: ``platform_admin``, ``soc_lead``, ``auditor``) carry ids,
counts, hashes, versions and codes only, from ``bronze_stats()``, ``signal_stats()``,
``bronze_counters``, ``bronze_seals`` and the backend tables. No Bronze row, payload, title
or entity key is ever read here.

**The life cycle**, each step one audit record (an outbox event of aggregate
``layer_backend``) carrying its justification where it has one, and **no activity
entry**: there is no work item (BD-001; the bank's change management is outside KNOTS).

1. ``uploadConformanceReport`` (``platform_admin``): the report of ``vs-layers
   conformance``. Its SHA-256 is recomputed for this backend (a mismatch is refused,
   ``report_mismatch``) and its signature checked with the deployment's checkpoint key
   (ADR 0006). An unverified signature is stored as such; no activation accepts it.
2. ``approveLayerBackendOwner``: an ``approver`` of the owner group, who did not upload the
   report, approves exactly that report and its configuration hash, with a justification.
3. ``activateLayerBackend``: another ``platform_admin`` than the uploader, naming the
   report, version, configuration hash, instance and owner approval again, with a
   justification and the confirmed outsourcing assessment (``outsourcingAssessmentConfirmed``,
   FINMA Circular 2018/3, DORA Art. 28 to 30). ``vibesoar_policy.layers
   .backend_activation_allowed`` decides; the table's trigger checks the report again. An
   owner approval is good for one activation only (``owner_approval_used``, LY-040): one an
   earlier activation named, or one decided before the backend's last deactivation, is
   refused. The audit record names the activation row (``activationId``); the worker's
   loader loads no activation without it.
4. ``deactivateLayerBackend``: any ``platform_admin``, at once, with a reason. Every
   worker's loader sees it within 5 s.

Refusals: 403 ``no_rule`` without the role; otherwise 409 with the policy's reason code
(``vibesoar_contracts.layers.LayersRefusal``).
"""

import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Final

from pydantic import JsonValue
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content.views import approval_of
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.layers.settings import LayersApiSettings
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, ErrorCode
from vibesoar_contracts.layers import (
    AUDIT_BACKEND_ACTIVATED,
    AUDIT_BACKEND_DEACTIVATED,
    AUDIT_BACKEND_OWNER_APPROVED,
    AUDIT_CONFORMANCE_UPLOADED,
    BUILTIN_BACKEND,
    DEFAULT_EXTERNAL_CAP,
    BackendActivate,
    BackendDeactivate,
    BackendOwnerApproval,
    BronzeStats,
    BronzeStatsDay,
    BronzeStatsQuery,
    ConformanceCaseResult,
    ConformanceReport,
    ConformanceReportUpload,
    LayerBackend,
    LayerBackendActivation,
    LayerBackendActivationKind,
    LayerBackendCapability,
    LayerBackendSummary,
    LayerGap,
    LayerShipping,
    LayerSourceCounts,
    LayersRefusal,
    LayerStatus,
    SealSummary,
)
from vibesoar_db import models as db
from vibesoar_layers import VERSION as BUILTIN_VERSION
from vibesoar_layers.ceilings import EXCLUDED_SOURCES, ceiling, recorded
from vibesoar_layers.conformance.report import check_upload
from vibesoar_layers.export import allowed
from vibesoar_layers.settings import BronzeSettings
from vibesoar_policy.engine import can
from vibesoar_policy.layers import (
    BackendFacts,
    ConformanceReportFacts,
    LayersDecision,
    OwnerApprovalFacts,
    backend_activation_allowed,
    backend_owner_approval_allowed,
    deactivate_allowed,
)
from vibesoar_policy.model import Action, Resource, ResourceKind

AGGREGATE: Final = "layer_backend"
SIGNAL_STATS_DAYS: Final = 32
"""``signal_stats()`` covers at most 32 days, so the status window does too."""
MAX_LISTED: Final = 200
LOCK_SQL: Final = text("SELECT pg_advisory_xact_lock(hashtext('vibesoar.layers:backends'))")
"""One activation or deactivation at a time, so at most one backend is active."""


def forbidden(reason: str = "no_rule") -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason})


def conflict(message: str, reason: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Layer backend not found")


def _refuse(decision: LayersDecision) -> None:
    refusal = decision.refusal
    if refusal is None:
        return
    if refusal is LayersRefusal.NO_RULE:
        raise forbidden()
    raise conflict(f"Refused: {refusal.value}", refusal.value)


def require_reader(principal: Principal) -> None:
    if not can(principal, Action.LAYERS_READ, Resource(kind=ResourceKind.LAYERS)):
        raise forbidden()


def _require(principal: Principal, action: Action) -> None:
    if not can(principal, action, Resource(kind=ResourceKind.LAYER_BACKEND)):
        raise forbidden()


def _emit(
    session: AsyncSession,
    principal: Principal,
    event_type: str,
    backend_id: str,
    body: dict[str, JsonValue],
) -> None:
    """One audit record and no activity entry (no work item, BD-001)."""
    emit(
        session,
        event_type=event_type,
        aggregate_type=AGGREGATE,
        aggregate_id=backend_id,
        actor_id=principal.user_id,
        payload={"backendId": backend_id, **body},
    )


async def latest_rows(session: AsyncSession) -> dict[str, db.LayerBackendActivation]:
    """The last activation or deactivation per backend."""
    rows = await session.scalars(
        select(db.LayerBackendActivation)
        .ext(distinct_on(db.LayerBackendActivation.backend_id))
        .order_by(
            db.LayerBackendActivation.backend_id,
            db.LayerBackendActivation.at.desc(),
            db.LayerBackendActivation.id.desc(),
        )
    )
    return {r.backend_id: r for r in rows}


def active_id(latest: dict[str, db.LayerBackendActivation]) -> str | None:
    active = sorted(b for b, r in latest.items() if r.kind is LayerBackendActivationKind.ACTIVATE)
    return active[0] if active else None


def _builtin_summary() -> LayerBackendSummary:
    return LayerBackendSummary(
        id=BUILTIN_BACKEND,
        active=True,
        builtin=True,
        adapter_version=BUILTIN_VERSION,
        capabilities=[LayerBackendCapability.BRONZE_READ],
    )


async def _unshipped(session: AsyncSession, since: datetime | None) -> dict[str, int]:
    """Per source: rows stored minus rows shipped since ``since`` (counts only)."""
    query = select(
        db.BronzeCounter.source_id,
        func.sum(db.BronzeCounter.stored - db.BronzeCounter.shipped),
    ).group_by(db.BronzeCounter.source_id)
    if since is not None:
        query = query.where(
            db.BronzeCounter.hour >= since.replace(minute=0, second=0, microsecond=0)
        )
    found = {str(s): int(n or 0) for s, n in (await session.execute(query)).all()}
    return {s: max(0, n) for s, n in found.items() if allowed(ceiling(s), DEFAULT_EXTERNAL_CAP)}


async def _summary(
    session: AsyncSession, backend_id: str, row: db.LayerBackendActivation | None
) -> LayerBackendSummary:
    active = row is not None and row.kind is LayerBackendActivationKind.ACTIVATE
    version = row.adapter_version if row is not None else None
    if version is None:
        version = await session.scalar(
            select(db.LayerConformanceReport.adapter_version)
            .where(db.LayerConformanceReport.backend_id == backend_id)
            .order_by(db.LayerConformanceReport.uploaded_at.desc())
            .limit(1)
        )
    waiting = sum((await _unshipped(session, row.at)).values()) if active and row else 0
    degraded = await _degraded(session, row.at) if active and row else False
    return LayerBackendSummary(
        id=backend_id,
        active=active,
        builtin=False,
        adapter_version=version,
        classification_cap=DEFAULT_EXTERNAL_CAP,
        instance_id=row.instance_id if active and row else None,
        configuration_sha256=row.configuration_sha256 if active and row else None,
        activated_at=row.at if active and row else None,
        unshipped_items=waiting,
        degraded=degraded,
    )


SHIPPED_STEP: Final = "bronze_shipped"
DECIDED: Final = frozenset({"passed", "failed"})


def degraded_from(runs: Iterable[Sequence[Mapping[str, object]]]) -> bool:
    """Whether the newest decided ``bronze_shipped`` step of ``runs`` (newest run first)
    failed (LY-031): a failure marks the backend degraded, a later pass clears it."""
    for steps in runs:
        for step in steps:
            if step.get("name") == SHIPPED_STEP and step.get("status") in DECIDED:
                return step.get("status") == "failed"
    return False


async def _degraded(session: AsyncSession, since: datetime) -> bool:
    """The canary runs since the activation, newest first (ids and steps only)."""
    runs = await session.scalars(
        select(db.CanaryRun.steps)
        .where(db.CanaryRun.started_at >= since)
        .order_by(db.CanaryRun.started_at.desc())
        .limit(50)
    )
    return degraded_from(runs)


async def _external_ids(session: AsyncSession) -> list[str]:
    ids = set(await session.scalars(select(db.LayerBackendActivation.backend_id).distinct()))
    ids |= set(await session.scalars(select(db.LayerConformanceReport.backend_id).distinct()))
    ids.discard(BUILTIN_BACKEND)
    return sorted(ids)


async def _bronze_days(
    session: AsyncSession, start: datetime, end: datetime
) -> list[BronzeStatsDay]:
    rows = (
        await session.execute(
            text(
                "SELECT source_id, day, items, emitted, ignored, rejected, duplicate, bytes, "
                "dropped_budget, awaiting_outcome FROM bronze_stats(:start, :end)"
            ),
            {"start": start, "end": end},
        )
    ).all()
    return [
        BronzeStatsDay(
            source_id=source_id,
            day=day,
            items=items,
            emitted=emitted,
            ignored=ignored,
            rejected=rejected,
            duplicate=duplicate,
            bytes=size,
            dropped_budget=dropped,
            awaiting_outcome=awaiting,
        )
        for (
            source_id,
            day,
            items,
            emitted,
            ignored,
            rejected,
            duplicate,
            size,
            dropped,
            awaiting,
        ) in rows
    ]


async def bronze_stats(
    session: AsyncSession, principal: Principal, query: BronzeStatsQuery
) -> BronzeStats:
    require_reader(principal)
    days = await _bronze_days(session, query.from_, query.to)
    if query.source_id is not None:
        days = [d for d in days if d.source_id == query.source_id]
    return BronzeStats(from_=query.from_, to=query.to, days=days)


async def _gold_joined(session: AsyncSession, start: datetime, end: datetime) -> dict[str, int]:
    rows = (
        await session.execute(
            text(
                "SELECT source_id, sum(correlated) FROM signal_stats(:start, :end, 'day') "
                "GROUP BY source_id"
            ),
            {"start": start, "end": end},
        )
    ).all()
    return {str(s): int(n or 0) for s, n in rows}


async def _gaps(session: AsyncSession, backend_id: str | None) -> list[LayerGap]:
    """Per source and UTC day: rows purged locally before they were shipped (counts)."""
    if backend_id is None:
        return []
    rows = (
        await session.execute(
            select(db.BronzeCounter.source_id, db.BronzeCounter.hour, db.BronzeCounter.gaps)
            .where(db.BronzeCounter.gaps > 0)
            .order_by(db.BronzeCounter.source_id, db.BronzeCounter.hour)
        )
    ).all()
    per_day: dict[tuple[str, date], int] = {}
    for source, hour, count in rows:
        key = (str(source), hour.astimezone(UTC).date())
        per_day[key] = per_day.get(key, 0) + int(count)
    return [
        LayerGap(backend_id=backend_id, source_id=source, day=day, count=count)
        for (source, day), count in sorted(per_day.items())
    ][:500]


async def status(
    session: AsyncSession, principal: Principal, now: datetime, bronze: BronzeSettings
) -> LayerStatus:
    """``getLayers``: the window is the retention, at most 32 days (``signal_stats()``). A
    source Bronze never records (``portal``, LAYERS L4) has no rows and is listed as such."""
    require_reader(principal)
    start = now - timedelta(days=min(bronze.retention_days, SIGNAL_STATS_DAYS))
    per_source: dict[str, dict[str, int]] = {}
    for day in await _bronze_days(session, start, now):
        counts = per_source.setdefault(day.source_id, {})
        for name, value in (
            ("bronze_items", day.items),
            ("bronze_bytes", day.bytes),
            ("dropped_budget", day.dropped_budget),
            ("silver_signals", day.emitted),
            ("ignored", day.ignored),
            ("rejected", day.rejected),
            ("duplicates", day.duplicate),
        ):
            counts[name] = counts.get(name, 0) + value
    joined = await _gold_joined(session, start, now)
    for excluded in EXCLUDED_SOURCES:
        per_source.setdefault(excluded, {})
    sources = [
        LayerSourceCounts(
            source_id=source,
            classification=ceiling(source),
            bronze_enabled=recorded(source),
            gold_joined=joined.get(source, 0),
            **counts,
        )
        for source, counts in sorted(per_source.items())
    ][:200]
    sealed = (
        await session.execute(
            select(func.count(), func.max(db.BronzeSeal.sealed_at)).where(
                db.BronzeSeal.hour >= start, db.BronzeSeal.hour < now
            )
        )
    ).one()
    latest = await latest_rows(session)
    external = active_id(latest)
    backends = [_builtin_summary()]
    if external is not None:
        backends.append(await _summary(session, external, latest[external]))
    last = sorted(latest.values(), key=lambda r: r.at)[-1].backend_id if latest else None
    return LayerStatus(
        bronze_enabled=bronze.enabled,
        window_from=start,
        window_to=now,
        retention=bronze.retention(),
        backends=backends,
        sources=sources,
        seals=SealSummary(sealed_hours=int(sealed[0] or 0), last_sealed_at=sealed[1]),
        gaps=await _gaps(session, external or last),
    )


async def list_backends(session: AsyncSession, principal: Principal) -> list[LayerBackendSummary]:
    require_reader(principal)
    latest = await latest_rows(session)
    found = [_builtin_summary()]
    for backend_id in await _external_ids(session):
        found.append(await _summary(session, backend_id, latest.get(backend_id)))
    return found


def report_of(row: db.LayerConformanceReport) -> ConformanceReport:
    return ConformanceReport(
        id=str(row.id),
        backend_id=row.backend_id,
        adapter_version=row.adapter_version,
        configuration_sha256=row.configuration_sha256,
        environment=row.environment,
        cases=[ConformanceCaseResult.model_validate(c) for c in row.cases],
        passed=row.passed,
        ran_at=row.ran_at,
        report_sha256=row.report_sha256,
        key_id=row.key_id,
        signature_verified=row.signature_verified,
        uploaded_by=row.uploaded_by,
        uploaded_at=row.uploaded_at,
    )


def activation_of(row: db.LayerBackendActivation) -> LayerBackendActivation:
    return LayerBackendActivation(
        id=str(row.id),
        backend_id=row.backend_id,
        kind=row.kind,
        adapter_version=row.adapter_version,
        instance_id=row.instance_id,
        configuration_sha256=row.configuration_sha256,
        conformance_report_id=str(row.conformance_report_id) if row.conformance_report_id else None,
        actor_id=row.actor_id,
        requested_by=row.requested_by,
        owner_approved_by=row.owner_approved_by,
        owner_approval_id=str(row.owner_approval_id) if row.owner_approval_id else None,
        justification=row.justification,
        reason=row.reason,
        at=row.at,
    )


async def _shipping(
    session: AsyncSession, backend_id: str, since: datetime | None
) -> list[LayerShipping]:
    files = (
        await session.execute(
            select(
                db.LayerShipment.source_id,
                func.max(db.LayerShipment.shipped_at),
                func.max(db.LayerShipment.reconciled_at),
                func.count(),
            )
            .where(db.LayerShipment.backend_id == backend_id)
            .group_by(db.LayerShipment.source_id)
        )
    ).all()
    gaps: dict[str, int] = {}
    for gap in await _gaps(session, backend_id):
        gaps[gap.source_id] = gaps.get(gap.source_id, 0) + gap.count
    waiting = await _unshipped(session, since) if since is not None else {}
    shipped = {str(s): (last, reconciled, int(n)) for s, last, reconciled, n in files}
    sources = sorted(set(shipped) | set(gaps) | {s for s, n in waiting.items() if n})
    return [
        LayerShipping(
            source_id=source,
            last_shipped_at=shipped[source][0] if source in shipped else None,
            last_reconciled_at=shipped[source][1] if source in shipped else None,
            files=shipped[source][2] if source in shipped else 0,
            unshipped_items=waiting.get(source, 0),
            gaps=gaps.get(source, 0),
        )
        for source in sources
    ][:MAX_LISTED]


async def backend_detail(
    session: AsyncSession, principal: Principal, backend_id: str
) -> LayerBackend:
    require_reader(principal)
    return await _detail(session, backend_id)


async def _detail(session: AsyncSession, backend_id: str) -> LayerBackend:
    if backend_id == BUILTIN_BACKEND:
        return LayerBackend(backend=_builtin_summary())
    activations = list(
        await session.scalars(
            select(db.LayerBackendActivation)
            .where(db.LayerBackendActivation.backend_id == backend_id)
            .order_by(db.LayerBackendActivation.at.desc(), db.LayerBackendActivation.id.desc())
            .limit(MAX_LISTED)
        )
    )
    reports = list(
        await session.scalars(
            select(db.LayerConformanceReport)
            .where(db.LayerConformanceReport.backend_id == backend_id)
            .order_by(db.LayerConformanceReport.uploaded_at.desc())
            .limit(MAX_LISTED)
        )
    )
    if not activations and not reports:
        raise not_found()
    latest = activations[0] if activations else None
    since = (
        latest.at
        if latest is not None and latest.kind is LayerBackendActivationKind.ACTIVATE
        else None
    )
    return LayerBackend(
        backend=await _summary(session, backend_id, latest),
        activations=[activation_of(r) for r in activations],
        reports=[report_of(r) for r in reports],
        shipping=await _shipping(session, backend_id, since),
    )


def _report_facts(row: db.LayerConformanceReport) -> ConformanceReportFacts:
    return ConformanceReportFacts(
        report_id=str(row.id),
        backend_id=row.backend_id,
        adapter_version=row.adapter_version,
        configuration_sha256=row.configuration_sha256,
        environment=row.environment,
        passed=row.passed,
        signature_verified=row.signature_verified,
        uploaded_by=row.uploaded_by,
    )


async def _report(session: AsyncSession, report_id: str) -> db.LayerConformanceReport | None:
    try:
        key = uuid.UUID(report_id)
    except ValueError:
        return None
    return await session.get(db.LayerConformanceReport, key)


async def upload_report(
    session: AsyncSession,
    principal: Principal,
    backend_id: str,
    body: ConformanceReportUpload,
    key: bytes | None,
    now: datetime,
) -> ConformanceReport:
    _require(principal, Action.LAYERS_CONFORMANCE_UPLOAD)
    if backend_id == BUILTIN_BACKEND:
        raise conflict(
            "The built-in backend is never activated", LayersRefusal.BUILTIN_BACKEND.value
        )
    check = check_upload(backend_id, body, key)
    if not check.hash_ok:
        raise conflict(
            "The report's hash does not match its content for this backend",
            LayersRefusal.REPORT_MISMATCH.value,
        )
    known = await session.scalar(
        select(db.LayerConformanceReport.id).where(
            db.LayerConformanceReport.report_sha256 == body.report_sha256
        )
    )
    if known is not None:
        raise conflict("This report was uploaded before", "already_uploaded")
    if body.ran_at > now:
        raise conflict("A report is uploaded after it ran", "report_from_the_future")
    await ensure_caller(session, principal)
    passed = all(c.passed for c in body.cases)
    row = db.LayerConformanceReport(
        id=uuid.uuid4(),
        backend_id=backend_id,
        adapter_version=body.adapter_version,
        configuration_sha256=body.configuration_sha256,
        environment=body.environment,
        cases=[c.model_dump(mode="json", by_alias=True) for c in body.cases],
        passed=passed,
        ran_at=body.ran_at,
        report_sha256=body.report_sha256,
        key_id=body.key_id,
        signature=body.signature,
        signature_verified=check.signature_ok,
        uploaded_by=principal.user_id,
        uploaded_at=now,
    )
    session.add(row)
    await session.flush()
    _emit(
        session,
        principal,
        AUDIT_CONFORMANCE_UPLOADED,
        backend_id,
        {
            "reportId": str(row.id),
            "adapterVersion": row.adapter_version,
            "configurationSha256": row.configuration_sha256,
            "environment": row.environment.value,
            "passed": passed,
            "failedCases": [c.case.value for c in body.cases if not c.passed],
            "reportSha256": row.report_sha256,
            "keyId": row.key_id,
            "signatureVerified": row.signature_verified,
        },
    )
    await session.flush()
    await session.refresh(row)
    return report_of(row)


async def approve_owner(
    session: AsyncSession,
    principal: Principal,
    settings: LayersApiSettings,
    backend_id: str,
    body: BackendOwnerApproval,
    now: datetime,
) -> Approval:
    """The owner's approval of a conformance report. The policy refuses a missing report;
    the second check of it only narrows the type."""
    _require(principal, Action.LAYERS_BACKEND_APPROVE_OWNER)
    report = await _report(session, body.conformance_report_id)
    if report is not None and report.backend_id != backend_id:
        report = None
    facts = BackendFacts(
        backend_id=backend_id,
        adapter_version=report.adapter_version if report is not None else "",
        configuration_sha256=body.configuration_sha256,
        instance_id="",
        owner_group=settings.owner_group,
        report=_report_facts(report) if report is not None else None,
        justification=body.justification,
    )
    _refuse(backend_owner_approval_allowed(principal, facts))
    if report is None:
        raise conflict("No such report", LayersRefusal.REPORT_MISSING.value)
    again = await session.scalar(
        select(db.Approval.id).where(
            db.Approval.subject_type == ApprovalSubjectType.LAYER_BACKEND,
            db.Approval.subject_id == str(report.id),
            db.Approval.approver_id == principal.user_id,
        )
    )
    if again is not None:
        raise conflict("You approved this report already", "already_approved")
    await ensure_caller(session, principal)
    approval = db.Approval(
        id=uuid.uuid4(),
        subject_type=ApprovalSubjectType.LAYER_BACKEND,
        subject_id=str(report.id),
        step=1,
        requested_by=report.uploaded_by,
        approver_id=principal.user_id,
        decision=ApprovalDecision.APPROVE,
        note=body.note,
        decided_at=now,
    )
    session.add(approval)
    await session.flush()
    _emit(
        session,
        principal,
        AUDIT_BACKEND_OWNER_APPROVED,
        backend_id,
        {
            "approvalId": str(approval.id),
            "reportId": str(report.id),
            "adapterVersion": report.adapter_version,
            "configurationSha256": report.configuration_sha256,
            "ownerGroup": settings.owner_group,
            "justification": body.justification,
            "note": body.note,
        },
    )
    await session.flush()
    return approval_of(approval)


async def _owner_approval(
    session: AsyncSession, approval_id: str, report: db.LayerConformanceReport | None
) -> OwnerApprovalFacts | None:
    """The facts of an owner approval of ``report``. The approval is of the report, and a
    report has exactly one configuration hash (``backend_owner_approval_allowed`` refused
    any other at approval time)."""
    try:
        key = uuid.UUID(approval_id)
    except ValueError:
        return None
    row = await session.get(db.Approval, key)
    if (
        row is None
        or row.subject_type is not ApprovalSubjectType.LAYER_BACKEND
        or row.approver_id is None
    ):
        return None
    used = await session.scalar(
        select(db.LayerBackendActivation.id)
        .where(
            db.LayerBackendActivation.kind == LayerBackendActivationKind.ACTIVATE,
            db.LayerBackendActivation.owner_approval_id == row.id,
        )
        .limit(1)
    )
    return OwnerApprovalFacts(
        approval_id=str(row.id),
        approver_id=row.approver_id,
        report_id=row.subject_id,
        configuration_sha256=report.configuration_sha256 if report is not None else "",
        approved=row.decision is ApprovalDecision.APPROVE,
        decided_at=row.decided_at,
        used=used is not None,
    )


async def _last_deactivated_at(session: AsyncSession, backend_id: str) -> datetime | None:
    """When ``backend_id`` was last deactivated: an owner approval decided before it is
    used up (LY-040)."""
    return await session.scalar(
        select(func.max(db.LayerBackendActivation.at)).where(
            db.LayerBackendActivation.backend_id == backend_id,
            db.LayerBackendActivation.kind == LayerBackendActivationKind.DEACTIVATE,
        )
    )


async def activate(
    session: AsyncSession,
    principal: Principal,
    settings: LayersApiSettings,
    backend_id: str,
    body: BackendActivate,
    now: datetime,
) -> LayerBackend:
    """Activate a backend under the lock. The policy refuses a missing report or approval;
    the second check of them only narrows the types."""
    _require(principal, Action.LAYERS_BACKEND_ACTIVATE)
    await session.execute(LOCK_SQL)
    report = await _report(session, body.conformance_report_id)
    approval = await _owner_approval(session, body.owner_approval_id, report)
    facts = BackendFacts(
        backend_id=backend_id,
        adapter_version=body.adapter_version,
        configuration_sha256=body.configuration_sha256,
        instance_id=body.instance_id,
        owner_group=settings.owner_group,
        report=_report_facts(report) if report is not None else None,
        owner_approval=approval,
        justification=body.justification,
        outsourcing_assessment=body.outsourcing_assessment_confirmed,
        active_backend_id=active_id(await latest_rows(session)),
        last_deactivated_at=await _last_deactivated_at(session, backend_id),
    )
    _refuse(backend_activation_allowed(principal, facts))
    if report is None or approval is None:
        raise conflict("Refused", LayersRefusal.REPORT_MISSING.value)
    row = db.LayerBackendActivation(
        id=uuid.uuid4(),
        backend_id=backend_id,
        kind=LayerBackendActivationKind.ACTIVATE,
        adapter_version=body.adapter_version,
        instance_id=body.instance_id,
        configuration_sha256=body.configuration_sha256,
        conformance_report_id=report.id,
        actor_id=principal.user_id,
        requested_by=report.uploaded_by,
        owner_approved_by=approval.approver_id,
        owner_approval_id=uuid.UUID(approval.approval_id),
        justification=body.justification,
        reason=body.note,
        at=now,
    )
    session.add(row)
    await session.flush()
    _emit(
        session,
        principal,
        AUDIT_BACKEND_ACTIVATED,
        backend_id,
        {
            "activationId": str(row.id),
            "reportId": str(report.id),
            "adapterVersion": body.adapter_version,
            "configurationSha256": body.configuration_sha256,
            "instanceId": body.instance_id,
            "requestedBy": report.uploaded_by,
            "ownerApprovalId": approval.approval_id,
            "ownerApprovedBy": approval.approver_id,
            "justification": body.justification,
            "outsourcingAssessmentConfirmed": True,
            "note": body.note,
        },
    )
    await session.flush()
    return await _detail(session, backend_id)


async def deactivate(
    session: AsyncSession,
    principal: Principal,
    backend_id: str,
    body: BackendDeactivate,
    now: datetime,
) -> LayerBackend:
    _require(principal, Action.LAYERS_BACKEND_DEACTIVATE)
    await session.execute(LOCK_SQL)
    _refuse(deactivate_allowed(principal, backend_id, active_id(await latest_rows(session))))
    row = db.LayerBackendActivation(
        id=uuid.uuid4(),
        backend_id=backend_id,
        kind=LayerBackendActivationKind.DEACTIVATE,
        actor_id=principal.user_id,
        justification=body.justification,
        reason=body.reason,
        at=now,
    )
    session.add(row)
    await session.flush()
    payload: dict[str, JsonValue] = {"deactivationId": str(row.id), "reason": body.reason}
    if body.justification is not None:
        payload["justification"] = body.justification
    _emit(session, principal, AUDIT_BACKEND_DEACTIVATED, backend_id, payload)
    await session.flush()
    return await _detail(session, backend_id)
