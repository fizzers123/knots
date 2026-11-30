"""Activations outside the routes: the baseline on first start, break-glass, and the
release and integrity checks of ``vs-config`` (ADR 0017 sections 2, 4 and 5).

- **Baseline** (section 4, step 4): on the first start with no activation of a domain, the
  shipped baseline becomes version 1 in PROD, promoted by KNOTS
  (``config.baseline_activated`` with its compiled hash). No four-eyes: it is
  byte-identical to the code that ran before (the golden test proves it).
- **Break-glass** (runbook section 9): ``vs-config activate`` on the host, with the
  database owner role, re-activates a version that was in PROD before when no admin can
  sign in, never past a promotion that recorded ``restorePrevious: blocked``. It writes
  ``config.break_glass`` and chains it at once; the CLI then signs an audit checkpoint.
  The activation's kind is the banner flag: it stays set until the next promotion or
  rollback, which a second admin does through the normal life cycle.
- **Check** (``vs-config check``): the version PROD runs against this code, before a
  deploy: its stored value hashes the same, loads, passes today's guardrails and sweep,
  and its documents at the commit still compile to the same hash.
- **Verify** (``vs-config verify``): the tables are consistent: every compiled value
  hashes to its ``compiled_sha256``, the activations chain, and the version PROD runs is
  the last one activated.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import pairwise

import structlog
from fastapi import FastAPI
from knots.repository import ContentRepository, RepositoryError
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.compliance.catalog import ComplianceSettings
from vibesoar_api.config import content, crossdomain, holds, store, validation
from vibesoar_api.config.views import compiled_text
from vibesoar_api.kernel.events import emit
from vibesoar_compliance import CatalogError, load_catalog
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import compile_compliance
from vibesoar_contracts.config import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_BREAK_GLASS,
    CODE_POLICY_VERSION,
    COMPILED_STATUSES,
    IN_PROD_STATUSES,
    POLICY_VERSION_KEY,
    ConfigActivationKind,
    ConfigCheckKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
    RestorePrevious,
)
from vibesoar_db import models as db
from vibesoar_policy.config.domains import CompiledValue, SuiteSet, rbac_value, spec_for
from vibesoar_policy.config.refusals import ConfigRefusedError
from vibesoar_policy.config.sla.legacy import adoptable

log = structlog.get_logger("vibesoar.config")

KNOTS = "knots"
"""Who activates the baseline: KNOTS itself (``author_id`` and ``activated_by``)."""
BREAK_GLASS_ACTOR = "break-glass"
"""``activated_by`` of a break-glass activation; the operating system login is in the
event (``os:<login>``)."""
BASELINE_LOCK = int.from_bytes(b"KBLN")
"""The advisory lock of the baseline activation and the adoption."""


class ActivationError(RuntimeError):
    """A break-glass or check refusal: a short reason code, never a value."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def ensure_baseline(session: AsyncSession, now: datetime) -> list[ConfigDomainId]:
    """Activate the shipped baseline for every domain that has never been activated.
    Idempotent and safe in several processes (an advisory lock per transaction). Returns
    the domains it activated.

    A held domain is skipped: the installation decided otherwise before the domain existed
    (FT-040: its own ``sla_policies`` rows), and those sources keep deciding until it adopts
    them. A baseline that fails its guardrails raises: CI proves it never happens, and the
    activation fails closed if it did (G16). The record names the code baseline as the
    policy version, because before the first activation the code baseline decided (G10)."""
    done: list[ConfigDomainId] = []
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": BASELINE_LOCK})
    for domain in ConfigDomainId:
        if await store.latest_activation(session, domain) is not None:
            continue
        if await store.prod_row(session, domain) is not None:
            continue
        held = await holds.baseline_hold(session, domain)
        if held is not None:
            log.warning("config baseline held", domain=domain.value, reason=held)
            continue
        spec = spec_for(domain)
        compiled = spec.baseline()
        sweep = await asyncio.to_thread(validation.guardrail_run, spec, compiled)
        if not sweep.passed:
            raise ActivationError("baseline_guardrails_failed")
        files = content.baseline_files(domain)
        digest = compiled.sha256()
        row = db.ConfigVersion(
            id=uuid.uuid4(),
            domain=domain,
            version=await store.last_number(session, domain) + 1,
            origin=ConfigVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=files.content_sha256,
            compiled=store.stored(compiled),
            compiled_sha256=digest,
            schema_version=1,
            status=ConfigVersionStatus.IN_PROD,
            author_id=KNOTS,
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
            emergency=False,
        )
        session.add(row)
        await session.flush()
        for kind in (ConfigCheckKind.SCHEMA, ConfigCheckKind.COMPILE, ConfigCheckKind.GUARDRAILS):
            session.add(
                db.ConfigCheck(
                    version_id=row.id,
                    kind=kind,
                    passed=True,
                    compiled_sha256=None if kind is ConfigCheckKind.SCHEMA else digest,
                    failures=[],
                    failure_count=0,
                    checked_at=now,
                )
            )
        activation = db.ConfigActivation(
            id=uuid.uuid4(),
            domain=domain,
            version_id=row.id,
            from_version_id=None,
            kind=ConfigActivationKind.BASELINE,
            activated_by=KNOTS,
            activated_at=now,
        )
        session.add(activation)
        await session.flush()
        identity: dict[str, JsonValue] = (
            {"policySha256": rbac_value(compiled).policy.sha256()}
            if domain is ConfigDomainId.RBAC
            else {}
        )
        emit(
            session,
            event_type=AUDIT_BASELINE_ACTIVATED,
            aggregate_type="config_version",
            aggregate_id=f"{domain.value}:{row.version}",
            actor_id=None,
            payload={
                "domain": domain.value,
                "version": row.version,
                "activationId": str(activation.id),
                "contentSha256": row.content_sha256,
                "compiledSha256": digest,
                **identity,
                "guardrailDecisions": sweep.decisions,
                POLICY_VERSION_KEY: CODE_POLICY_VERSION,
            },
        )
        await session.flush()
        done.append(domain)
    return done


Lifespan = Callable[[FastAPI], AbstractAsyncContextManager[None]]
STATE_KEY = "config_baseline_hook"


def install_baseline(
    app: FastAPI, session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]]
) -> None:
    """Wrap the app's lifespan: activate the baseline once at start. A database that is
    not reachable yet only logs; the next start (or ``vs-config``) tries again. With no
    loadable version the loader fails ``/readyz`` (G16, CF-021), never this hook: any error
    of the activation is logged and never blocks the start."""
    if getattr(app.state, STATE_KEY, False):
        return
    setattr(app.state, STATE_KEY, True)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        try:
            async with session_factory() as session, session.begin():
                activated = await ensure_baseline(session, datetime.now(UTC))
            if activated:
                log.info("config baseline activated", domains=[d.value for d in activated])
        except Exception as error:
            log.warning("config baseline not activated", error_type=type(error).__name__)
        async with previous(application):
            yield

    app.router.lifespan_context = lifespan


ADOPTED_FROM: dict[ConfigDomainId, str] = {
    ConfigDomainId.SLA: "sla_policies",
    ConfigDomainId.COMPLIANCE: "compliance_data_dir",
}
"""The held domains an installation adopts its own values for, and where those values
decided before: the ``sla_policies`` rows (FT-040), the compliance data directory
``VIBESOAR_COMPLIANCE_DATA_DIR`` (FT-093). Not ``privacy`` (AN-012): nothing decided before
that domain, so there is nothing an adoption could be equivalent to, and an adoption skips
the owner approval and four-eyes; an installation's own controllers and templates arrive as
version 2 through the life cycle (``not_adoptable``). Not ``insider`` (AN-021) for the same
reasons, the stricter choice: no insider case could open before the domain, and an
installation's own trigger kinds, legal entities and periods widen nothing without the DPO
team's approval, so they arrive as version 2 (``not_adoptable``)."""


async def _adoptable_sla(session: AsyncSession, files: content.DomainFiles) -> CompiledValue:
    rows = await holds.table_rows(session)
    try:
        return adoptable(files.documents, rows)
    except ConfigRefusedError:
        raise ActivationError("documents_refused") from None
    except ValueError:
        raise ActivationError("differs_from_legacy") from None


def _adoptable_compliance(files: content.DomainFiles) -> CompiledValue:
    """The documents compile, and decide exactly what the installation's data directory
    decides (the same compiled hash), so nothing changes on the day of the adoption. An
    unreadable directory never decided (every compliance request answered 500), so it is
    refused as ``legacy_unreadable``."""
    try:
        compiled = compile_compliance(files.documents)
    except ConfigRefusedError:
        raise ActivationError("documents_refused") from None
    try:
        theirs = CompiledCompliance.from_catalog(load_catalog(ComplianceSettings().data_dir))
    except CatalogError:
        raise ActivationError("legacy_unreadable") from None
    if compiled.sha256() != theirs.sha256():
        raise ActivationError("differs_from_legacy")
    return compiled


@dataclass(frozen=True)
class AdoptResult:
    domain: ConfigDomainId
    version: int
    activation_id: str
    compiled_sha256: str


async def adopt(
    session: AsyncSession,
    *,
    domain: ConfigDomainId,
    files: content.DomainFiles,
    commit_sha: str,
    reason: str,
    operator: str,
    now: datetime,
) -> AdoptResult:
    """Version 1 of a held domain from the installation's own values (``holds``): the
    documents at ``commit_sha`` must compile to exactly what the sources of before decide
    (for ``sla``: the ``sla_policies`` rows; for ``compliance``: the data directory of
    ``VIBESOAR_COMPLIANCE_DATA_DIR``), so nothing changes on that day either, and no
    four-eyes is needed, as for the shipped baseline. Activated like a baseline
    (``config.baseline_activated``, naming the commit and ``adoptedFrom``); the loader then
    checks it like any committed version (its suite at the commit, the recompile from git).
    A domain that is not held is refused: the shipped baseline is the one to activate.
    The caller commits."""
    if not reason.strip():
        raise ActivationError("reason_required")
    if domain not in ADOPTED_FROM:
        raise ActivationError("not_adoptable")
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": BASELINE_LOCK})
    if await store.last_number(session, domain) > 0:
        raise ActivationError("already_activated")
    if await holds.baseline_hold(session, domain) is None:
        raise ActivationError("not_held")
    if domain is ConfigDomainId.SLA:
        compiled: CompiledValue = await _adoptable_sla(session, files)
    else:
        compiled = _adoptable_compliance(files)
    spec = spec_for(domain)
    run = await asyncio.to_thread(validation.guardrail_run, spec, compiled)
    if not run.passed:
        raise ActivationError("guardrails_failed")
    if await crossdomain.conflicts_in_prod(session, domain, compiled):
        raise ActivationError(crossdomain.SLA_EXCEEDS_REPORTING_CLOCK)
    digest = compiled.sha256()
    row = db.ConfigVersion(
        id=uuid.uuid4(),
        domain=domain,
        version=1,
        origin=ConfigVersionOrigin.COMMIT,
        commit_sha=commit_sha,
        content_sha256=files.content_sha256,
        compiled=store.stored(compiled),
        compiled_sha256=digest,
        schema_version=1,
        status=ConfigVersionStatus.IN_PROD,
        author_id=KNOTS,
        contributor_ids=[],
        committed_at=now,
        synced_at=now,
        emergency=False,
    )
    session.add(row)
    await session.flush()
    activation = db.ConfigActivation(
        id=uuid.uuid4(),
        domain=domain,
        version_id=row.id,
        from_version_id=None,
        kind=ConfigActivationKind.BASELINE,
        activated_by=KNOTS,
        activated_at=now,
    )
    session.add(activation)
    await session.flush()
    emit(
        session,
        event_type=AUDIT_BASELINE_ACTIVATED,
        aggregate_type="config_version",
        aggregate_id=f"{domain.value}:{row.version}",
        actor_id=operator[:64],
        payload={
            "domain": domain.value,
            "version": row.version,
            "activationId": str(activation.id),
            "commitSha": commit_sha,
            "contentSha256": row.content_sha256,
            "compiledSha256": digest,
            "adoptedFrom": ADOPTED_FROM[domain],
            "reason": reason[:2000],
            "tool": "vs-config",
            POLICY_VERSION_KEY: CODE_POLICY_VERSION,
        },
    )
    await session.flush()
    return AdoptResult(domain, row.version, str(activation.id), digest)


async def break_glass_pending(session: AsyncSession, domain: ConfigDomainId) -> bool:
    """The banner flag: the domain's latest activation was a break-glass, and no
    promotion or rollback through the life cycle has followed."""
    latest = await store.latest_activation(session, domain)
    return latest is not None and latest.kind is ConfigActivationKind.BREAK_GLASS


@dataclass(frozen=True)
class BreakGlassResult:
    domain: ConfigDomainId
    version: int
    from_version: int | None
    activation_id: str
    compiled_sha256: str


async def break_glass(
    session: AsyncSession,
    *,
    domain: ConfigDomainId,
    number: int,
    reason: str,
    operator: str,
    now: datetime,
) -> BreakGlassResult:
    """Re-activate ``number``, a version that was in PROD before, without the life cycle.
    Fail closed: the value must hash to its record, load, and pass today's guardrails
    and sweep (G16). The caller commits and signs a checkpoint.

    Without a PROD version there is nothing to return to: a first activation is the
    baseline's. A version was in PROD when it was promoted, is the baseline, or is an
    adopted version 1 that was activated (FT-093; the database holds the same rule,
    migration 0045). A promotion that recorded ``restorePrevious: blocked`` (a security
    fix) blocks the return to every version before it, for break-glass as for the
    rollback. Outside a request nothing binds the version (``kernel.events``), so the
    record names the one in force when the operator acted, as every request's record
    does (G10)."""
    if not reason.strip():
        raise ActivationError("reason_required")
    prod = await store.prod_row(session, domain, lock=True)
    target = await session.scalar(
        select(db.ConfigVersion)
        .where(db.ConfigVersion.domain == domain, db.ConfigVersion.version == number)
        .with_for_update()
    )
    if target is None:
        raise ActivationError("unknown_version")
    if prod is None:
        raise ActivationError("no_prod_version")
    if prod.id == target.id:
        raise ActivationError("already_in_prod")
    activated = await session.scalar(
        select(db.ConfigActivation.id).where(db.ConfigActivation.version_id == target.id).limit(1)
    )
    adopted = (
        target.origin is ConfigVersionOrigin.COMMIT
        and target.version == 1
        and target.author_id == KNOTS
    )
    was_prod = (
        target.promoted_at is not None
        or target.origin is ConfigVersionOrigin.BASELINE
        or (adopted and activated is not None)
    )
    if target.status is not ConfigVersionStatus.RETIRED or not was_prod:
        raise ActivationError("never_in_prod")
    blocked = await session.scalar(
        select(db.ConfigVersion.version)
        .where(
            db.ConfigVersion.domain == domain,
            db.ConfigVersion.version > target.version,
            db.ConfigVersion.restore_previous == RestorePrevious.BLOCKED,
        )
        .limit(1)
    )
    if blocked is not None:
        raise ActivationError("restore_blocked")
    stored_text = compiled_text(target)
    if stored_text is None or not store.compiled_ok(target):
        raise ActivationError("hash_mismatch")
    today = await asyncio.to_thread(validation.check_today, stored_text, SuiteSet(domain), domain)
    if not today.guardrails_passed:
        raise ActivationError("guardrails_failed")
    if await crossdomain.conflicts_in_prod(session, domain, spec_for(domain).load(stored_text)):
        raise ActivationError(crossdomain.SLA_EXCEEDS_REPORTING_CLOCK)
    prod.status = ConfigVersionStatus.RETIRED
    await session.flush()
    target.status = ConfigVersionStatus.IN_PROD
    await session.flush()
    activation = db.ConfigActivation(
        id=uuid.uuid4(),
        domain=domain,
        version_id=target.id,
        from_version_id=prod.id,
        kind=ConfigActivationKind.BREAK_GLASS,
        activated_by=BREAK_GLASS_ACTOR,
        activated_at=now,
    )
    session.add(activation)
    await session.flush()
    emit(
        session,
        event_type=AUDIT_BREAK_GLASS,
        aggregate_type="config_version",
        aggregate_id=f"{domain.value}:{target.version}",
        actor_id=operator[:64],
        payload={
            "domain": domain.value,
            "version": target.version,
            "fromVersion": prod.version,
            "activationId": str(activation.id),
            "compiledSha256": target.compiled_sha256,
            "reason": reason[:2000],
            "tool": "vs-config",
            "bannerPending": True,
            POLICY_VERSION_KEY: f"{domain.value}:{prod.version}",
        },
    )
    await session.flush()
    return BreakGlassResult(
        domain, target.version, prod.version, str(activation.id), target.compiled_sha256 or ""
    )


@dataclass
class Report:
    passed: bool = True
    lines: list[dict[str, JsonValue]] = field(default_factory=list)

    def add(self, check: str, ok: bool, **details: JsonValue) -> None:
        self.passed = self.passed and ok
        self.lines.append({"check": check, "passed": ok, **details})


async def check_prod(session: AsyncSession, repository: ContentRepository | None) -> Report:
    """``vs-config check``: the version PROD runs, against this release's code. A held
    domain is skipped: its sources of before decide, so nothing runs to check (FT-040)."""
    report = Report()
    for domain in ConfigDomainId:
        prod = await store.prod_row(session, domain)
        if (
            prod is None
            and await store.latest_activation(session, domain) is None
            and await holds.baseline_hold(session, domain) is not None
        ):
            continue
        if prod is None:
            report.add(f"{domain.value}:prod", False, reason="no_prod_version")
            continue
        stored_text = compiled_text(prod)
        if stored_text is None or not store.compiled_ok(prod):
            report.add(f"{domain.value}:hash", False, version=prod.version, reason="hash_mismatch")
            continue
        today = await asyncio.to_thread(
            validation.check_today, stored_text, SuiteSet(domain), domain
        )
        report.add(
            f"{domain.value}:guardrails",
            today.guardrails_passed,
            version=prod.version,
            refusalPaths=list(today.refusal_paths),
        )
        if prod.commit_sha is None or repository is None:
            continue
        try:
            files = await content.files_at(repository, domain, prod.commit_sha)
        except RepositoryError:
            report.add(f"{domain.value}:recompile", False, reason="repository_unavailable")
            continue
        if files.content_sha256 != prod.content_sha256:
            report.add(f"{domain.value}:recompile", False, reason="hash_mismatch")
            continue
        try:
            again = spec_for(domain).compile(files.documents).sha256()
        except ConfigRefusedError as error:
            report.add(
                f"{domain.value}:recompile",
                False,
                reason="refused",
                refusalPaths=[r.path for r in error.refusals[:20]],
            )
            continue
        report.add(
            f"{domain.value}:recompile",
            again == prod.compiled_sha256,
            version=prod.version,
            compiledSha256=again,
        )
    return report


async def verify(session: AsyncSession) -> Report:
    """``vs-config verify``: the configuration tables are consistent."""
    report = Report()
    for domain in ConfigDomainId:
        rows = list(
            await session.scalars(
                select(db.ConfigVersion)
                .where(db.ConfigVersion.domain == domain)
                .order_by(db.ConfigVersion.version)
            )
        )
        bad: list[JsonValue] = [
            r.version
            for r in rows
            if (r.status in COMPILED_STATUSES or r.compiled is not None)
            and not store.compiled_ok(r)
        ]
        report.add(f"{domain.value}:compiled-hashes", not bad, versions=len(rows), mismatched=bad)
        activations = list(
            await session.scalars(
                select(db.ConfigActivation)
                .where(db.ConfigActivation.domain == domain)
                .order_by(db.ConfigActivation.activated_at, db.ConfigActivation.id)
            )
        )
        chained = all(
            after.from_version_id == before.version_id for before, after in pairwise(activations)
        )
        report.add(f"{domain.value}:activations", chained, activations=len(activations))
        in_prod = [r for r in rows if r.status in IN_PROD_STATUSES]
        last = activations[-1].version_id if activations else None
        consistent = (not activations and not in_prod) or (
            len(in_prod) == 1 and in_prod[0].id == last
        )
        number = {r.id: r.version for r in rows}
        report.add(
            f"{domain.value}:prod",
            consistent,
            prodVersion=in_prod[0].version if len(in_prod) == 1 else None,
            lastActivated=None if last is None else number.get(last),
        )
    return report
