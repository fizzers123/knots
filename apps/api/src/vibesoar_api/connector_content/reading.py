"""The read routes of the connector life cycle (ADR 0018 section 8). Everything here
answers with ids, counts, hashes, request names, schema paths and field names, and the
committed documents of a definition (which hold slot names, never a secret, a reference
value or a rendered path). The instance host is shown to platform admins only."""

import base64
import binascii
import difflib
import json
import re
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from knots.repository import ContentRepository
from pydantic import JsonValue, ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import (
    common,
    dependencies,
    facts,
    rules,
    store,
    validation,
)
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.connector_content.views import (
    activation_of,
    approval_of,
    check_of,
    load_of,
    ref_of,
    scenario_run_of,
    shadow_run_of,
    test_run_of,
    version_of,
)
from vibesoar_api.connector_runtime.instances import InstanceSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_connector_sdk.content import StructuralDiff, summarize
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_contracts.common import Page
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    AUDIT_EVIDENCE_READ,
    CODE_CONNECTORS,
    FLAG_KINDS,
    MAX_DEFINITION_BYTES,
    ActionRunCount,
    ConnectorActionDetail,
    ConnectorActivationKind,
    ConnectorAsOf,
    ConnectorAsOfQuery,
    ConnectorCheckKind,
    ConnectorDefinitionSummary,
    ConnectorDiff,
    ConnectorDiffQuery,
    ConnectorEvidence,
    ConnectorLoadStatus,
    ConnectorRunStatus,
    ConnectorScenarioRun,
    ConnectorShadowRun,
    ConnectorStopState,
    ConnectorTestEnvironment,
    ConnectorTestRun,
    ConnectorTextDiff,
    ConnectorVersion,
    ConnectorVersionDetail,
    ConnectorVersionOrigin,
    ConnectorVersionQuery,
    ConnectorVersionStatus,
    DryRunMode,
)
from vibesoar_contracts.enums import ActionRunStatus, ErrorCode, Role
from vibesoar_db import models as db
from vibesoar_policy.model import Action, ResourceKind

PROCESS_WINDOW_SECONDS = 15
"""A process counts as running when it reported within this window (polls every 5 s)."""
TIER0_NAMESPACE = {"cyberark": "pam", "entra-pim": "pim"}
_COUNTS = text("SELECT metric, key, status, total FROM topology_counts(:since)")


def _require_read(principal: Principal) -> None:
    rules.require(principal, Action.CONNECTOR_READ, ResourceKind.CONNECTOR)


def instance_host() -> str | None:
    """The host (and port) of the instance, as ``InstanceHost``; never a path."""
    try:
        parts = urlsplit(InstanceSettings().mock_world_url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    return f"{host}:{port}" if port is not None else host


async def _loads(session: AsyncSession, connector_id: str) -> list[db.ConnectorLoad]:
    rows = await session.scalars(
        select(db.ConnectorLoad)
        .where(db.ConnectorLoad.connector_id == connector_id)
        .order_by(db.ConnectorLoad.last_seen_at.desc())
        .limit(500)
    )
    latest: dict[str, db.ConnectorLoad] = {}
    for row in rows:
        latest.setdefault(row.process_instance, row)
    return list(latest.values())[:200]


async def _manifest(
    session: AsyncSession, connector_id: str, prod: db.ConnectorVersion | None
) -> CompiledDefinition | None:
    """The definition shown in the list: PROD's, else the newest compiled version's."""
    candidates = [prod] if prod is not None else []
    candidates += list(
        await session.scalars(
            select(db.ConnectorVersion)
            .where(
                db.ConnectorVersion.connector_id == connector_id,
                db.ConnectorVersion.compiled.is_not(None),
            )
            .order_by(db.ConnectorVersion.version.desc())
            .limit(5)
        )
    )
    for row in candidates:
        found = store.compiled_unchecked(row)
        if found is not None:
            return found
    return None


async def definition_view(
    session: AsyncSession, connector_id: str, now: datetime, *, admin: bool
) -> ConnectorDefinitionSummary | None:
    prod = await store.prod_row(session, connector_id)
    manifest = await _manifest(session, connector_id, prod)
    if manifest is None:
        return None
    in_test = await store.in_test_row(session, connector_id)
    numbers = await store.numbers(session, connector_id)
    loads = await _loads(session, connector_id)
    recent = [
        load
        for load in loads
        if (now - load.last_seen_at).total_seconds() <= PROCESS_WINDOW_SECONDS
    ]
    loaded_by = sum(
        1
        for load in recent
        if prod is not None
        and load.version_id == prod.id
        and load.status is ConnectorLoadStatus.LOADED
    )
    rollback = None
    if prod is not None and prod.status is ConnectorVersionStatus.DEGRADED:
        target_id = await store.rollback_target_id(session, prod)
        if target_id is not None and prod.restore_previous is not RestorePrevious.BLOCKED:
            rollback = numbers.get(target_id)
    stop = await store.open_stop(session, connector_id)
    upgrade = await session.scalar(
        select(db.ConnectorVersion.id)
        .where(
            db.ConnectorVersion.connector_id == connector_id,
            db.ConnectorVersion.origin == ConnectorVersionOrigin.UPGRADE,
            db.ConnectorVersion.status.in_(
                [ConnectorVersionStatus.VALIDATED, ConnectorVersionStatus.IN_TEST]
            ),
        )
        .limit(1)
    )
    return ConnectorDefinitionSummary(
        connector_id=connector_id,
        product=manifest.product,
        capabilities=list(manifest.capabilities),
        role=manifest.role,
        prod=None if prod is None else ref_of(prod),
        test=None if in_test is None else ref_of(in_test),
        rollback_version=rollback,
        instance_host=instance_host() if admin else None,
        loads=[load_of(load, numbers[load.version_id]) for load in loads],
        processes=len(recent),
        loaded_by=loaded_by,
        stopped=None
        if stop is None
        else ConnectorStopState(
            stopped_by=stop.activated_by, stopped_at=stop.activated_at, activation_id=str(stop.id)
        ),
        upgrade_pending=upgrade is not None,
    )


async def summary_or_404(
    session: AsyncSession, connector_id: str, now: datetime, *, admin: bool
) -> ConnectorDefinitionSummary:
    found = await definition_view(session, connector_id, now, admin=admin)
    if found is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Connector definition not found")
    return found


def is_admin(principal: Principal) -> bool:
    return Role.PLATFORM_ADMIN in principal.roles


async def list_definitions(
    session: AsyncSession, principal: Principal, now: datetime
) -> list[ConnectorDefinitionSummary]:
    _require_read(principal)
    found: list[ConnectorDefinitionSummary] = []
    for connector_id in await store.known_connectors(session):
        view = await definition_view(session, connector_id, now, admin=is_admin(principal))
        if view is not None:
            found.append(view)
    return found


def _encode(number: int) -> str:
    return base64.urlsafe_b64encode(f"v{number}".encode()).decode().rstrip("=")


def _decode(cursor: str | None) -> int | None:
    if cursor is None:
        return None
    try:
        raw = base64.urlsafe_b64decode((cursor + "=" * (-len(cursor) % 4)).encode()).decode()
        if not raw.startswith("v") or not raw[1:].isdigit():
            raise ValueError(raw)
        return int(raw[1:])
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from None


async def list_versions(
    session: AsyncSession, principal: Principal, connector_id: str, query: ConnectorVersionQuery
) -> Page[ConnectorVersion]:
    _require_read(principal)
    statement = select(db.ConnectorVersion).where(db.ConnectorVersion.connector_id == connector_id)
    if query.status is not None:
        statement = statement.where(db.ConnectorVersion.status == query.status)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(db.ConnectorVersion.version < after)
    rows = list(
        await session.scalars(
            statement.order_by(db.ConnectorVersion.version.desc()).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    return Page[ConnectorVersion](
        items=[version_of(r) for r in rows],
        next_cursor=_encode(rows[-1].version) if more and rows else None,
    )


async def readable_version(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
) -> db.ConnectorVersion:
    """The version for a reader, or for the owner team reviewing exactly it."""
    rules.require_version_route(principal, settings.owner_group)
    row = await store.version_row(session, connector_id, number)
    rules.require_version_read(principal, settings.owner_group, row)
    return row


async def latest_checks(session: AsyncSession, row: db.ConnectorVersion) -> list[db.ConnectorCheck]:
    found = await session.scalars(
        select(db.ConnectorCheck)
        .where(db.ConnectorCheck.version_id == row.id)
        .order_by(db.ConnectorCheck.checked_at.desc(), db.ConnectorCheck.id.desc())
    )
    latest: dict[ConnectorCheckKind, db.ConnectorCheck] = {}
    for check in found:
        latest.setdefault(check.kind, check)
    return [latest[k] for k in ConnectorCheckKind if k in latest]


def _compiled_json(row: db.ConnectorVersion) -> dict[str, JsonValue] | None:
    data = store.compiled_bytes(row)
    if data is None:
        return None
    loaded: dict[str, JsonValue] = json.loads(data)
    return loaded


async def get_version(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    repository: ContentRepository,
) -> ConnectorVersionDetail:
    """A version whose files no longer verify stays readable; its documents are never
    shown unverified."""
    row = await readable_version(session, principal, settings, connector_id, number)
    found = await common.files_or_none(repository, settings, row)
    compiled = store.compiled_unchecked(row) if row.compiled_sha256 is not None else None
    compiled_json = _compiled_json(row) if compiled is not None else None
    return ConnectorVersionDetail(
        version=version_of(row),
        summary=None if compiled is None else summarize(compiled),
        documents=[] if found is None else found.documents(),
        compiled=compiled_json,
        checks=[check_of(c) for c in await latest_checks(session, row)],
    )


def _compiled_or_conflict(row: db.ConnectorVersion) -> CompiledDefinition:
    found = store.compiled_unchecked(row)
    if found is None:
        raise store.conflict("The version did not compile", "not_compiled")
    return found


async def _text_diffs(
    repository: ContentRepository,
    settings: ConnectorContentSettings,
    before_row: db.ConnectorVersion,
    after_row: db.ConnectorVersion,
) -> list[ConnectorTextDiff]:
    before = await common.files_or_none(repository, settings, before_row)
    after = await common.files_or_none(repository, settings, after_row)
    if before is None or after is None:
        return []
    texts: list[ConnectorTextDiff] = []
    for relative in sorted({*before.files, *after.files}):
        old = before.files.get(relative, b"").decode("utf-8", errors="replace")
        new = after.files.get(relative, b"").decode("utf-8", errors="replace")
        if old == new:
            continue
        diff = "".join(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                f"v{before_row.version}/{relative}",
                f"v{after_row.version}/{relative}",
            )
        )
        try:
            texts.append(
                ConnectorTextDiff(
                    path=after.content_path(relative),
                    unified_diff=diff[: 2 * MAX_DEFINITION_BYTES],
                )
            )
        except ValidationError:
            continue
    return texts[:200]


async def diff_of(
    repository: ContentRepository,
    settings: ConnectorContentSettings,
    row: db.ConnectorVersion,
    other: db.ConnectorVersion,
) -> ConnectorDiff:
    if other.version == row.version:
        raise store.conflict("A diff compares two versions", "same_version")
    structural = common_diff(_compiled_or_conflict(other), _compiled_or_conflict(row))
    texts = await _text_diffs(repository, settings, other, row)
    return structural.to_contract(row.connector_id, row.version, other.version, texts)


def common_diff(before: CompiledDefinition, after: CompiledDefinition) -> StructuralDiff:
    found = validation.diff_or_none(before, after)
    if found is None:
        raise store.conflict("The versions are of two connectors", "not_comparable")
    return found


async def get_diff(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    query: ConnectorDiffQuery,
    repository: ContentRepository,
) -> ConnectorDiff:
    row = await readable_version(session, principal, settings, connector_id, number)
    if query.against == "prod":
        other = await store.prod_row(session, connector_id)
        if other is None:
            raise store.conflict("No version runs in PROD", "no_prod_version")
    else:
        other = await store.version_row(session, connector_id, int(query.against))
    return await diff_of(repository, settings, row, other)


async def list_test_runs(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
) -> list[ConnectorTestRun]:
    row = await readable_version(session, principal, settings, connector_id, number)
    runs = await session.scalars(
        select(db.ConnectorTestRun)
        .where(db.ConnectorTestRun.version_id == row.id)
        .order_by(db.ConnectorTestRun.started_at.desc(), db.ConnectorTestRun.id.desc())
        .limit(200)
    )
    return [test_run_of(r, row) for r in runs]


async def list_scenario_runs(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
) -> list[ConnectorScenarioRun]:
    row = await readable_version(session, principal, settings, connector_id, number)
    runs = await session.scalars(
        select(db.ConnectorScenarioRun)
        .where(db.ConnectorScenarioRun.version_id == row.id)
        .order_by(db.ConnectorScenarioRun.started_at.desc(), db.ConnectorScenarioRun.id.desc())
        .limit(500)
    )
    return [scenario_run_of(r, row) for r in runs]


async def list_shadow_runs(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
) -> list[ConnectorShadowRun]:
    row = await readable_version(session, principal, settings, connector_id, number)
    numbers = await store.numbers(session, connector_id)
    runs = await session.scalars(
        select(db.ConnectorShadowRun)
        .where(db.ConnectorShadowRun.version_id == row.id)
        .order_by(db.ConnectorShadowRun.started_at.desc(), db.ConnectorShadowRun.id.desc())
        .limit(200)
    )
    return [shadow_run_of(r, row, numbers) for r in runs]


async def _run_counts(session: AsyncSession, action_id: str, now: datetime) -> list[ActionRunCount]:
    """Runs of the action by status, across row level security, from ``topology_counts``
    (counts only, never a run, a target or a work item)."""
    counts: dict[ActionRunStatus, int] = {}
    for metric, key, status, total in await session.execute(
        _COUNTS, {"since": now - timedelta(days=1)}
    ):
        if metric == "action_runs" and key == action_id and status is not None:
            run_status = ActionRunStatus(status)
            counts[run_status] = counts.get(run_status, 0) + int(total)
    return [ActionRunCount(status=s, count=c) for s, c in sorted(counts.items())]


async def _coverage(session: AsyncSession, row: db.ConnectorVersion) -> float | None:
    found = await session.scalar(
        select(db.ConnectorTestRun.script_coverage_percent)
        .where(
            db.ConnectorTestRun.version_id == row.id,
            db.ConnectorTestRun.environment != ConnectorTestEnvironment.PROD,
            db.ConnectorTestRun.status == ConnectorRunStatus.PASSED,
        )
        .order_by(db.ConnectorTestRun.started_at.desc())
        .limit(1)
    )
    return None if found is None else float(found)


async def get_action_detail(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    action_id: str,
    now: datetime,
) -> ConnectorActionDetail:
    _require_read(principal)
    kind = ACTION_KINDS.get(action_id)
    if kind is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Action not found")
    try:
        playbooks = dependencies.playbook_actions(settings.playbook_dir)
    except dependencies.PlaybooksUnavailableError:
        playbooks = {}
    using, rules_using = dependencies.dependants(
        action_id, playbooks, await dependencies.enabled_rules(session)
    )
    counts = await _run_counts(session, action_id, now)
    if connector_id in CODE_CONNECTORS:
        if TIER0_NAMESPACE.get(connector_id) != kind.namespace:
            raise ApiError(404, ErrorCode.NOT_FOUND, "Action not found")
        return ConnectorActionDetail(
            connector_id=connector_id,
            kind=kind.contract(),
            effective_risk_class=kind.risk_floor,
            effective_blast_radius_limit=kind.blast_radius_ceiling,
            playbook_ids=using,
            automation_rule_ids=rules_using,
            run_counts=counts,
        )
    prod = await store.prod_row(session, connector_id)
    compiled = None if prod is None else store.compiled_unchecked(prod)
    plan = None if compiled is None else compiled.connector
    if prod is None or plan is None or action_id not in plan.actions:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Action not found")
    impl = plan.actions[action_id]
    script = impl if isinstance(impl, ScriptImplementation) else None
    return ConnectorActionDetail(
        connector_id=connector_id,
        version=prod.version,
        kind=kind.contract(),
        implementation=impl.implementation,
        request_names=impl.request_names(),
        script_path=None if script is None else script.script,
        script_sha256=None if script is None else script.script_sha256,
        script_coverage_percent=None if script is None else await _coverage(session, prod),
        effective_risk_class=impl.risk_class or kind.risk_floor,
        effective_blast_radius_limit=impl.blast_radius_limit or kind.blast_radius_ceiling,
        dry_run_mode=DryRunMode(impl.dry_run_mode.value),
        playbook_ids=using,
        automation_rule_ids=rules_using,
        run_counts=counts,
    )


def _require_evidence(principal: Principal) -> None:
    rules.require(principal, Action.CONNECTOR_EVIDENCE_READ, ResourceKind.CONNECTOR_VERSION)


async def get_as_of(
    session: AsyncSession, principal: Principal, connector_id: str, query: ConnectorAsOfQuery
) -> ConnectorAsOf:
    """``connector_activations`` is append-only: the version in force at ``at`` is the
    last switch at or before it, and it was stopped if a stop before it was not resumed
    before it."""
    _require_evidence(principal)
    numbers = await store.numbers(session, connector_id)
    rows = await store.activations(session, connector_id, limit=5000)
    before = [a for a in rows if a.activated_at <= query.at]
    switches = [a for a in before if a.kind not in FLAG_KINDS]
    if not switches:
        return ConnectorAsOf(connector_id=connector_id, at=query.at)
    last = switches[-1]
    version = await session.get(db.ConnectorVersion, last.version_id)
    stops = {a.id for a in before if a.kind is ConnectorActivationKind.STOP}
    ended = {
        a.ends_activation_id
        for a in before
        if a.kind is ConnectorActivationKind.RESUME and a.ends_activation_id is not None
    }
    return ConnectorAsOf(
        connector_id=connector_id,
        at=query.at,
        version=numbers[last.version_id],
        compiled_sha256=None if version is None else version.compiled_sha256,
        activation=activation_of(last, numbers),
        stopped=bool(stops - ended),
    )


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
AUDIT_CANARIES_RUN = "connector.canaries_run"
"""The canary round of a switch (written by the worker's canary watcher, CN-024)."""


async def _canary_run_ids(session: AsyncSession, row: db.ConnectorVersion) -> list[str]:
    """The flow canary runs of the version's canary rounds, as the audit trail records them;
    newest round first, at most 200 (CN-040: the evidence names its canaries)."""
    rounds = await session.scalars(
        select(db.AuditRecord.details)
        .where(
            db.AuditRecord.action == AUDIT_CANARIES_RUN,
            db.AuditRecord.resource == f"connector_version:{row.connector_id}:{row.version}",
        )
        .order_by(db.AuditRecord.seq.desc())
        .limit(50)
    )
    found: list[str] = []
    for details in rounds:
        payload = details.get("payload")
        ids = payload.get("flowRunIds") if isinstance(payload, dict) else None
        if isinstance(ids, list):
            found.extend(i for i in ids if isinstance(i, str) and _UUID.fullmatch(i))
    return list(dict.fromkeys(found))[:200]


async def get_evidence(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    repository: ContentRepository,
    now: datetime,
) -> ConnectorEvidence:
    """One bundle per version for internal audit; the read itself is audited
    (``connector.evidence_read``). The promotion gate as passed is in the audit record of
    the promotion (``connector.promoted_to_prod``)."""
    _require_evidence(principal)
    row = await store.version_row(session, connector_id, number)
    numbers = await store.numbers(session, connector_id)
    switched = await store.activation_of_version(session, row)
    diff = None
    against_id = None if switched is None else switched.from_version_id
    if against_id is not None and row.compiled is not None:
        against = await session.get(db.ConnectorVersion, against_id)
        if against is not None and against.compiled is not None:
            try:
                diff = await diff_of(repository, settings, row, against)
            except ApiError:
                diff = None
    test_runs = await session.scalars(
        select(db.ConnectorTestRun)
        .where(db.ConnectorTestRun.version_id == row.id)
        .order_by(db.ConnectorTestRun.started_at.desc())
        .limit(200)
    )
    scenario_runs = await session.scalars(
        select(db.ConnectorScenarioRun)
        .where(db.ConnectorScenarioRun.version_id == row.id)
        .order_by(db.ConnectorScenarioRun.started_at.desc())
        .limit(500)
    )
    shadow_runs = await session.scalars(
        select(db.ConnectorShadowRun)
        .where(db.ConnectorShadowRun.version_id == row.id)
        .order_by(db.ConnectorShadowRun.started_at.desc())
        .limit(200)
    )
    activations = [
        a for a in await store.activations(session, connector_id) if a.version_id == row.id
    ]
    loads = await session.scalars(
        select(db.ConnectorLoad)
        .where(db.ConnectorLoad.version_id == row.id)
        .order_by(db.ConnectorLoad.last_seen_at.desc())
        .limit(200)
    )
    approvals = await facts.owner_approvals(session, row)
    canary_run_ids = await _canary_run_ids(session, row)
    evidence = ConnectorEvidence(
        version=version_of(row),
        diff=diff,
        checks=[check_of(c) for c in await latest_checks(session, row)],
        test_runs=[test_run_of(r, row) for r in test_runs],
        scenario_runs=[scenario_run_of(r, row) for r in scenario_runs],
        shadow_runs=[shadow_run_of(r, row, numbers) for r in shadow_runs],
        approvals=[approval_of(a) for a in approvals][:20],
        activations=[activation_of(a, numbers) for a in activations][-200:],
        loads=[load_of(load, row.version) for load in loads],
        canary_run_ids=canary_run_ids,
        justification=row.justification,
        generated_at=now,
    )
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_EVIDENCE_READ,
        row,
        common.payload(
            row,
            testRuns=len(evidence.test_runs),
            scenarioRuns=len(evidence.scenario_runs),
            shadowRuns=len(evidence.shadow_runs),
            approvals=len(evidence.approvals),
            activations=len(evidence.activations),
        ),
    )
    await session.flush()
    return evidence
