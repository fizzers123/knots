"""Firewall decisions back into the firewall records (SM-011, SIMPLE S5).

The decision runner stores decisions in ``decisions``; the firewall module shows them on
its own records, which the API serves and the web reads:

- **Change assessments** (``firewall_change_risk``): a change record (entity
  ``<rule>~<fw-chg id>``) carries ``assessment``, the contract ``Decision`` of its
  request, ``pending`` until the worker has decided it. Once it is decided (by the PROD
  flow, or fail closed), ``assessment`` becomes the decision and ``risk`` (the contract
  ``RiskAssessment`` of ``getFirewallChange``) takes its risk class and the findings the
  contract can name; the usage KNOTS measured stays. Each projection emits one
  ``firewall.change_assessed`` ticket event: one system note and one audit record.
- **Recertification selections** (``firewall_recertification``): the rule entity carries
  ``recertificationSelection``, its newest finished selection. A derived copy of an
  audited decision (``decision.recorded``), so no event of its own.

Records are changed in system scope, under row locks; nothing here logs a value (ids and
counts only, NFR-07).
"""

import uuid
from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime
from typing import Final

import structlog
from pydantic import JsonValue, ValidationError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.decisions import DECISION_POINTS, Decision, DecisionStatus, Finding
from vibesoar_contracts.enums import EntityKind, RiskClass
from vibesoar_contracts.firewall import (
    FindingSeverity,
    RiskAssessment,
    RiskFinding,
    RiskFindingKind,
    UsageSummary,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows.decisions import decision_of

log = structlog.get_logger("vibesoar.firewall.decisions")

ASSESSMENT_KEY: Final = "assessment"
RISK_KEY: Final = "risk"
SELECTION_KEY: Final = "recertificationSelection"
RECORD_SEPARATOR: Final = "~"
CHANGE_ASSESSED: Final = "firewall.change_assessed"
VIA: Final = "firewall-policy"
VIA_LABEL: Final = "Firewall policy"
WINDOW_DAYS: Final = 90
BATCH: Final = 200

SEVERITIES: Final = {
    RiskClass.LOW: FindingSeverity.INFO,
    RiskClass.MEDIUM: FindingSeverity.WARNING,
    RiskClass.HIGH: FindingSeverity.HIGH,
    RiskClass.CRITICAL: FindingSeverity.HIGH,
}
MESSAGES: Final = {
    "firewall.change.overlap": "Rule #{policyId} matches part of the same traffic.",
    "firewall.change.conflict": "Rule #{policyId} overlaps and decides {action}.",
    "firewall.change.shadowed_by": "Rule #{policyId} matches all of this traffic first.",
    "firewall.change.shadows": (
        "The rule matches all traffic of rule #{policyId}, which never matches again."
    ),
    "firewall.change.unused": "No hits in {windowDays} days; consider removing the rule.",
    "firewall.change.blocks_traffic": (
        "{affectedFlows} flow(s) from {affectedSources} source(s) in the last {windowDays} "
        "days would be denied."
    ),
    "firewall.change.usage_unknown": (
        "The traffic log could not be read; the impact of the change is unknown."
    ),
}
"""English texts of the catalog keys the contract's ``RiskFinding`` can carry (the web
renders every key from its own i18n catalog)."""


class _Blank(defaultdict[str, str]):
    def __missing__(self, key: str) -> str:
        return "?"


def message(finding: Finding) -> str | None:
    template = MESSAGES.get(finding.message_key)
    if template is None:
        return None
    values = _Blank(str, {k: str(v) for k, v in finding.fields.items()})
    return template.format_map(values)[:500]


def risk_findings(findings: list[Finding]) -> list[RiskFinding]:
    """The findings the contract ``RiskAssessment`` can name; others stay in
    ``assessment`` only (``widens``, ``rulebase_unknown``, ...)."""
    known = {k.value for k in RiskFindingKind}
    mapped: list[RiskFinding] = []
    for finding in findings:
        text = message(finding)
        if finding.kind not in known or text is None:
            continue
        rule = finding.fields.get("ruleId")
        try:
            mapped.append(
                RiskFinding(
                    kind=RiskFindingKind(finding.kind),
                    severity=SEVERITIES[finding.severity],
                    rule_id=rule if isinstance(rule, str) else None,
                    message=text,
                )
            )
        except ValidationError:
            mapped.append(
                RiskFinding(
                    kind=RiskFindingKind(finding.kind),
                    severity=SEVERITIES[finding.severity],
                    message=text,
                )
            )
    return mapped


def _usage(raw: object) -> UsageSummary:
    try:
        return RiskAssessment.model_validate(raw).usage
    except ValidationError:
        return UsageSummary(
            window_days=WINDOW_DAYS,
            complete=False,
            hits=None,
            last_hit_at=None,
            affected_flows=None,
        )


def risk_of(decision: Decision, previous: object, at: datetime) -> RiskAssessment:
    """The contract view of a finished change assessment."""
    assessment = decision.assessment
    risk = assessment.risk_class if assessment is not None else RiskClass.HIGH
    return RiskAssessment(
        risk_class=risk,
        checked_at=decision.decided_at or at,
        findings=risk_findings(list(assessment.findings)) if assessment is not None else [],
        usage=_usage(previous),
    )


def producer(decision: Decision) -> str:
    """ "KNOTS Simple Firewall Rule Management, flow simple-firewall-risk v1" or the
    KNOTS default with its reason."""
    name = DECISION_POINTS[decision.point].simple_name
    if decision.decided_by is not None:
        return f"{name}, flow {decision.decided_by.flow_id} v{decision.decided_by.version}"
    reason = decision.fallback_reason.value if decision.fallback_reason is not None else "none"
    return f"the KNOTS default, fail closed ({reason.replace('_', ' ')})"


def _note_object(decision: Decision) -> str:
    assessment = decision.assessment
    if assessment is None:
        return f"the change risk as high: not assessed, {producer(decision)}"
    return (
        f"the change risk as {assessment.risk_class.value} "
        f"({assessment.verdict.value}, {len(assessment.findings)} finding(s)) "
        f"with {producer(decision)}"
    )[:500]


def _decision_id(attributes: Mapping[str, object]) -> uuid.UUID | None:
    raw = attributes.get(ASSESSMENT_KEY)
    found = raw.get("id") if isinstance(raw, dict) else None
    try:
        return uuid.UUID(str(found)) if found is not None else None
    except ValueError:
        return None


async def _project_change(session: AsyncSession, entity: db.Entity, now: datetime) -> bool:
    decision_id = _decision_id(entity.attributes)
    if decision_id is None:
        return False
    row = await session.get(db.Decision, decision_id)
    if row is None or row.status is DecisionStatus.PENDING:
        return False
    if row.point is not DecisionPoint.FIREWALL_CHANGE_RISK or row.testing:
        return False
    decision = decision_of(row)
    ticket_id = entity.attributes.get("ticketId")
    if not isinstance(ticket_id, str) or decision.subject != f"ticket:{ticket_id}":
        return False
    risk = risk_of(decision, entity.attributes.get(RISK_KEY), now)
    rule_id = entity.attributes.get("ruleId")
    attributes: dict[str, object] = dict(entity.attributes)
    attributes[ASSESSMENT_KEY] = decision.model_dump(mode="json", by_alias=True)
    attributes[RISK_KEY] = risk.model_dump(mode="json", by_alias=True)
    entity.attributes = attributes
    entity.updated_at = now
    payload: dict[str, JsonValue] = {
        "ticketId": ticket_id,
        "via": VIA,
        "viaLabel": VIA_LABEL,
        "verb": "assessed",
        "object": _note_object(decision),
        "entityRef": rule_id if isinstance(rule_id, str) else None,
        "decisionId": str(decision.id),
        "status": decision.status.value,
        "riskClass": risk.risk_class.value,
        "verdict": decision.assessment.verdict.value if decision.assessment else None,
        "flowId": decision.decided_by.flow_id if decision.decided_by else None,
        "version": decision.decided_by.version if decision.decided_by else None,
        "fallbackReason": decision.fallback_reason.value if decision.fallback_reason else None,
    }
    session.add(
        db.OutboxEvent(
            event_type=CHANGE_ASSESSED,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload=payload,
        )
    )
    return True


async def project_changes_in(session: AsyncSession, now: datetime) -> int:
    """Copy every finished assessment into its pending change record (the caller's
    transaction, in system scope)."""
    pending = func.jsonb_extract_path_text(db.Entity.attributes, ASSESSMENT_KEY, "status")
    records = list(
        await session.scalars(
            select(db.Entity)
            .where(
                db.Entity.kind == EntityKind.FIREWALL_RULE,
                db.Entity.id.like(f"%{RECORD_SEPARATOR}%"),
                pending == DecisionStatus.PENDING.value,
            )
            .order_by(db.Entity.id)
            .limit(BATCH)
            .with_for_update(skip_locked=True)
        )
    )
    done = 0
    for entity in records:
        if await _project_change(session, entity, now):
            done += 1
    await session.flush()
    return done


async def project_changes(sessions: async_sessionmaker[AsyncSession], now: datetime) -> int:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        done = await project_changes_in(session, now)
    if done:
        log.info("firewall change assessments projected", count=done)
    return done


async def project_selections_in(session: AsyncSession) -> int:
    """Put each rule's newest finished recertification selection on the rule (the
    caller's transaction, in system scope)."""
    latest = list(
        await session.scalars(
            select(db.Decision)
            .where(
                db.Decision.point == DecisionPoint.FIREWALL_RECERTIFICATION,
                db.Decision.status != DecisionStatus.PENDING,
                db.Decision.testing.is_(False),
            )
            .ext(distinct_on(db.Decision.subject))
            .order_by(db.Decision.subject, db.Decision.requested_at.desc(), db.Decision.id.desc())
        )
    )
    by_rule = {row.subject: row for row in latest}
    if not by_rule:
        return 0
    rules = await session.scalars(
        select(db.Entity)
        .where(
            db.Entity.kind == EntityKind.FIREWALL_RULE,
            db.Entity.id.in_(list(by_rule)),
            db.Entity.id.not_like(f"%{RECORD_SEPARATOR}%"),
        )
        .with_for_update(skip_locked=True)
    )
    done = 0
    for entity in rules:
        row = by_rule[entity.id]
        shown = entity.attributes.get(SELECTION_KEY)
        if isinstance(shown, dict) and shown.get("id") == str(row.id):
            continue
        attributes: dict[str, object] = dict(entity.attributes)
        attributes[SELECTION_KEY] = decision_of(row).model_dump(mode="json", by_alias=True)
        entity.attributes = attributes
        done += 1
    await session.flush()
    return done


async def project_selections(sessions: async_sessionmaker[AsyncSession]) -> int:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        done = await project_selections_in(session)
    if done:
        log.info("firewall recertification selections projected", count=done)
    return done
