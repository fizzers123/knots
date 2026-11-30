"""KNOTS Simple Firewall Rule Management: the firewall module's decisions (SM-011, ADR 0016).

- **Change risk** (``firewall_change_risk``, fail closed). Where the risk check ran in the
  request before, the module now *requests* an assessment: a pending row in ``decisions``
  about ``ticket:<FW-CHG id>`` with a context KNOTS builds from its own data (the rule as
  it is and as proposed, the firewall, the change kind and the usage the traffic log
  showed, counts only), and the worker job ``vibesoar.firewall.assess_changes``. The
  worker runs the PROD decision flow (``flows/simple-firewall-risk``, whose logic is
  ``risk.py``'s) and copies the result into the change record. Until then the record
  says "Assessment pending" and its risk counts as ``high``.
- **Recertification selection** (``firewall_recertification``, KNOTS default). After an
  import the module queues ``vibesoar.firewall.select_rules`` (``force``); the worker
  asks the flow about every rule. A campaign takes the rules whose review is due and,
  next to them, the rules the newest selection chose (or could not judge).

The decision informs; it never approves. The four-eyes rules of the ticket are unchanged.
The API cannot import the worker, so this module writes the request row and the job
itself, with the same checks as ``vibesoar_worker.flows.decisions.request``.
"""

import json
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Final

from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.queue import PERSON_WAITS_PRIORITY
from vibesoar_contracts.decisions import (
    DECISION_POINTS,
    MAX_CONTEXT_BYTES,
    AssessmentRecord,
    Decision,
    DecisionInput,
    DecisionRef,
    DecisionStatus,
    Verdict,
    subject_kind,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.firewall import (
    FirewallChangeKind,
    RiskAssessment,
    RuleSnapshot,
    UsageSummary,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db import models as db
from vibesoar_db.queueing import defer_unless_queued

CHANGE_POINT: Final = DecisionPoint.FIREWALL_CHANGE_RISK
RECERT_POINT: Final = DecisionPoint.FIREWALL_RECERTIFICATION
SIMPLE_NAME: Final = DECISION_POINTS[CHANGE_POINT].simple_name
QUEUE: Final = "decisions"
ASSESS_TASK: Final = "vibesoar.firewall.assess_changes"
ASSESS_LOCK: Final = "firewall-assess-changes"
SELECT_TASK: Final = "vibesoar.firewall.select_rules"
SELECT_LOCK: Final = "firewall-select-rules-import"
PENDING_RISK: Final = RiskClass.HIGH
"""What a change's risk counts as while its assessment is pending (fail closed)."""
REVIEW_VERDICTS: Final = frozenset({Verdict.SELECTED, Verdict.UNKNOWN})
"""Selections that put a rule into a campaign (``unknown``: fail closed)."""
REASONS: Final = {
    "orphaned": "orphaned",
    "unused": "unused",
    "any_any": "any to any",
    "owner_left": "owner left",
    "review_due": "review due",
    "input_incomplete": "not judged",
    "no_decision": "not judged",
}


class AssessmentRequestError(ValueError):
    """A decision request KNOTS cannot make (never shown with values)."""


def firewall_of(rule_id: str) -> str:
    """``firewall_rule:fw-zh-01-88`` is a rule of ``device:fw-zh-01`` (the rule base
    lookup of decision flows reads the rules with that prefix)."""
    name = rule_id.removeprefix("firewall_rule:").rsplit("-", 1)[0]
    return f"device:{name}"


def change_context(
    rule_id: str,
    kind: FirewallChangeKind,
    current: RuleSnapshot,
    proposed: RuleSnapshot,
    usage: UsageSummary,
) -> dict[str, JsonValue]:
    """What the change risk flow sees of a change: no addresses of clients, no free text
    (the affected sources are a count)."""
    return {
        "ruleId": rule_id,
        "firewallId": firewall_of(rule_id),
        "kind": kind.value,
        "current": current.model_dump(mode="json", by_alias=True),
        "proposed": proposed.model_dump(mode="json", by_alias=True),
        "usage": {
            "windowDays": usage.window_days,
            "complete": usage.complete,
            "hits": usage.hits,
            "affectedFlows": usage.affected_flows,
            "affectedSources": len(usage.affected_sources),
            "lastHitAt": usage.last_hit_at.isoformat() if usage.last_hit_at else None,
        },
    }


def pending_risk(usage: UsageSummary, now: datetime) -> RiskAssessment:
    """The contract view of a change while its assessment is pending."""
    return RiskAssessment(risk_class=PENDING_RISK, checked_at=now, findings=[], usage=usage)


async def request(
    session: AsyncSession,
    point: DecisionPoint,
    subject: str,
    context: Mapping[str, JsonValue],
    *,
    now: datetime,
    requested_by: str | None,
) -> Decision:
    """A pending decision about ``subject`` (an open request is reused, its context
    replaced). The caller queues the worker job in the same transaction."""
    try:
        data = json.dumps(dict(context), allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError):
        msg = "the context is not plain JSON"
        raise AssessmentRequestError(msg) from None
    if len(data.encode()) > MAX_CONTEXT_BYTES:
        msg = "the context is too large"
        raise AssessmentRequestError(msg)
    try:
        item = DecisionInput.model_validate(
            {
                "id": str(uuid.uuid4()),
                "point": point.value,
                "subject": subject,
                "context": json.loads(data),
                "requestedAt": now.isoformat(),
            }
        )
    except ValidationError:
        msg = "the subject is not a decision subject"
        raise AssessmentRequestError(msg) from None
    if subject_kind(item.subject) not in DECISION_POINTS[point].subjects:
        msg = "the decision point does not decide about this kind of subject"
        raise AssessmentRequestError(msg)
    stored: dict[str, object] = {"context": item.context}
    row = await session.scalar(
        select(db.Decision)
        .where(
            db.Decision.point == point,
            db.Decision.subject == item.subject,
            db.Decision.testing.is_(False),
            db.Decision.status == DecisionStatus.PENDING,
        )
        .with_for_update()
    )
    if row is not None:
        row.input = stored
    else:
        row = db.Decision(
            id=uuid.UUID(str(item.id)),
            point=point,
            subject=item.subject,
            status=DecisionStatus.PENDING,
            requested_at=now,
            requested_by=requested_by,
            input=stored,
            attempts=0,
            testing=False,
        )
        session.add(row)
    await session.flush()
    return view(row)


async def queue(session: AsyncSession, task: str, lock: str, args: Mapping[str, JsonValue]) -> None:
    """Insert the worker job in the caller's transaction (like ``kernel.queue``). A job
    that already waits is enough; without one the worker's minute sweep decides."""
    await defer_unless_queued(
        session,
        queue=QUEUE,
        task_name=task,
        priority=PERSON_WAITS_PRIORITY,
        queueing_lock=lock,
        args=args,
    )


def view(row: db.Decision) -> Decision:
    """The contract view of a decision row (the record validated again)."""
    spec = DECISION_POINTS[row.point]
    assessment = None
    if row.record is not None:
        assessment = AssessmentRecord.model_validate(row.record)
    decided_by = None
    if row.flow_id is not None and row.flow_version is not None and row.commit_sha is not None:
        decided_by = DecisionRef(
            flow_id=row.flow_id, version=row.flow_version, commit_sha=row.commit_sha
        )
    return Decision(
        id=str(row.id),
        point=row.point,
        capability=spec.capability,
        stage=spec.stage,
        subject=row.subject,
        status=row.status,
        requested_at=row.requested_at,
        decided_at=row.decided_at,
        decided_by=decided_by,
        fallback_reason=row.fallback_reason,
        assessment=assessment,
        testing=row.testing,
    )


async def latest_selections(session: AsyncSession, rule_ids: Sequence[str]) -> dict[str, Decision]:
    """The newest finished recertification selection per rule. A record that no longer
    validates selects nothing on its own."""
    if not rule_ids:
        return {}
    rows = await session.scalars(
        select(db.Decision)
        .where(
            db.Decision.point == RECERT_POINT,
            db.Decision.subject.in_(list(rule_ids)),
            db.Decision.status != DecisionStatus.PENDING,
            db.Decision.testing.is_(False),
        )
        .ext(distinct_on(db.Decision.subject))
        .order_by(db.Decision.subject, db.Decision.requested_at.desc(), db.Decision.id.desc())
    )
    found: dict[str, Decision] = {}
    for row in rows:
        try:
            found[row.subject] = view(row)
        except ValidationError:
            continue
    return found


def selects(decision: Decision | None) -> bool:
    """Whether a selection puts its rule into a campaign (``failed`` too: fail closed)."""
    if decision is None:
        return False
    if decision.assessment is None:
        return decision.status is DecisionStatus.FAILED
    return decision.assessment.verdict in REVIEW_VERDICTS


def reasons(decision: Decision) -> str:
    """ "unused, any to any (KNOTS Simple Firewall Rule Management, flow ... v1)"."""
    kinds = [f.kind for f in decision.assessment.findings] if decision.assessment else []
    words = list(dict.fromkeys(REASONS.get(k, k.replace("_", " ")) for k in kinds)) or [
        "not judged"
    ]
    if decision.decided_by is not None:
        by = f"{SIMPLE_NAME}, flow {decision.decided_by.flow_id} v{decision.decided_by.version}"
    else:
        by = "the KNOTS default"
    return f"{', '.join(words)} ({by})"
