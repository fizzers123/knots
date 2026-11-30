"""The review trigger: a suppression is suspended at once (ADR 0025 S4, Q3).

:func:`suspend_for_review` is the one place a trigger acts, in the caller's transaction:

1. one ``suppression_reviews`` row (unique per suppression and trigger reference, so one
   incident triggers a suppression's review once, even after a SOC lead resumed it);
2. the suppression becomes ``suspended`` (``review_required``) before the transaction
   commits, so the matching cache drops it within its maximum age and it stops hiding while
   a person looks;
3. one ``suppression.review_required`` event (an audit record and a system note on the
   creating ticket) and, when an incident triggered it, one ``suppression.review_noted`` on
   that incident ("N signals on its entities were suppressed by SUP-12 in the 30 days
   before"); ``suppression_review`` for the SOC leads.

:func:`review_on_true_positive` is trigger 1: a ``high`` or ``critical`` signal or incident
names an entity that one of a suppression's matches named within ``lookbackDays``, that its
scope names, or that is a host of its service. The detection paths call it in the
transaction that opens or joins the incident (at once); the sweep calls it for everything
else (an incident a person raised to ``high``, a severe signal that opened nothing) within a
minute. A ``testing`` (canary) item never triggers a review of real suppressions.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.suppressions import (
    SuppressionReviewReason,
    SuppressionReviewTrigger,
    SuppressionState,
)
from vibesoar_db import models as db
from vibesoar_policy.config.detection.active import guardrails_in_force
from vibesoar_worker.inventory import store as inventory_store
from vibesoar_worker.suppressions import events

DEFAULT_LOOKBACK_DAYS: Final = 30
"""``review.lookbackDays`` of version 1, used when no ``detection`` version is loaded (then
no suppression matches anyway, but a suspended one stays reviewable)."""


async def canonical(session: AsyncSession, refs: Sequence[str]) -> list[str]:
    """Each ref resolved through ``entity_aliases`` if known (read only)."""
    if not refs:
        return []
    rows = await session.execute(
        select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
            db.EntityAlias.alias.in_(list(refs))
        )
    )
    aliases = {str(a): str(e) for a, e in rows}
    return list(dict.fromkeys([*refs, *(aliases.get(r, r) for r in refs)]))


async def suspend_for_review(
    session: AsyncSession,
    row: db.Suppression,
    trigger: SuppressionReviewTrigger,
    trigger_ref: str,
    now: datetime,
    *,
    ticket_id: str | None = None,
    hidden_on_entities: int = 0,
) -> bool:
    """Suspend ``row`` for review once per ``trigger_ref``; ``False`` when it was triggered
    by this reference before or is not active."""
    if row.state is not SuppressionState.ACTIVE:
        return False
    inserted = await session.scalar(
        insert(db.SuppressionReviewRecord)
        .values(
            suppression_id=row.id,
            revision=row.revision,
            trigger=trigger,
            trigger_ref=trigger_ref[:80],
            ticket_id=ticket_id,
            triggered_at=now,
        )
        .on_conflict_do_nothing(index_elements=["suppression_id", "trigger_ref"])
        .returning(db.SuppressionReviewRecord.id)
    )
    if inserted is None:
        return False
    row.state = SuppressionState.SUSPENDED
    row.review_reason = SuppressionReviewReason.REVIEW_REQUIRED
    await session.flush()
    cause = {
        SuppressionReviewTrigger.TRUE_POSITIVE: f"a high or critical detection ({ticket_id})"
        if ticket_id
        else "a high or critical signal on its entities",
        SuppressionReviewTrigger.VOLUME: "more matches in a day than the limit",
        SuppressionReviewTrigger.FLAGGED: "a match was flagged as relevant",
        SuppressionReviewTrigger.SUSPENDED_ALL: "suspend all",
    }[trigger]
    events.write(
        session,
        "suppression.review_required",
        row,
        verb="suspended suppression",
        obj=f"{row.id} for review: {cause}",
        payload={
            "trigger": trigger.value,
            "triggerTicketId": ticket_id,
            "reviewReason": SuppressionReviewReason.REVIEW_REQUIRED.value,
            "hiddenOnEntities": hidden_on_entities,
        },
    )
    if ticket_id is not None and ticket_id != row.ticket_id:
        events.write(
            session,
            "suppression.review_noted",
            row,
            verb="noted:",
            obj=(
                f"{hidden_on_entities} signals on these entities were suppressed by {row.id} "
                "in the days before; it is suspended for review"
            ),
            payload={"creatingTicketId": row.ticket_id, "hiddenOnEntities": hidden_on_entities},
            ticket_id=ticket_id,
        )
    await events.notify_review(session, row)
    return True


async def review_on_true_positive(
    session: AsyncSession,
    *,
    entity_refs: Sequence[str],
    trigger_ref: str,
    now: datetime,
    ticket_id: str | None = None,
    testing: bool = False,
) -> list[str]:
    """Suspend every active suppression the true positive concerns; their ids. In the
    caller's transaction, in system scope (detection and the sweep are system writers)."""
    if testing or not entity_refs:
        return []
    guardrails = guardrails_in_force()
    lookback = guardrails.lookback_days if guardrails is not None else DEFAULT_LOOKBACK_DAYS
    named = await canonical(session, entity_refs)
    since = now - timedelta(days=lookback)
    hosts = await inventory_store.host_services(
        session, [e for e in named if e.startswith("device:")]
    )
    services = sorted({h.service_id for h in hosts})
    hidden_rows = await session.execute(
        select(db.SuppressionMatch.suppression_id, func.count())
        .join(db.Suppression, db.Suppression.id == db.SuppressionMatch.suppression_id)
        .where(
            db.Suppression.state == SuppressionState.ACTIVE,
            db.SuppressionMatch.matched_at >= since,
            or_(*(db.SuppressionMatch.entity_ids.contains([e]) for e in named)),
        )
        .group_by(db.SuppressionMatch.suppression_id)
    )
    hidden = {str(s): int(n) for s, n in hidden_rows}
    scoped = set(
        await session.scalars(
            select(db.Suppression.id).where(
                db.Suppression.state == SuppressionState.ACTIVE,
                or_(
                    *(db.Suppression.entity_ids.contains([e]) for e in named),
                    db.Suppression.service_id.in_(services or [""]),
                ),
            )
        )
    )
    candidates = sorted(set(hidden) | {str(s) for s in scoped})
    if not candidates:
        return []
    rows = await session.scalars(
        select(db.Suppression)
        .where(db.Suppression.id.in_(candidates))
        .order_by(db.Suppression.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    suspended: list[str] = []
    for row in rows:
        if await suspend_for_review(
            session,
            row,
            SuppressionReviewTrigger.TRUE_POSITIVE,
            trigger_ref,
            now,
            ticket_id=ticket_id,
            hidden_on_entities=hidden.get(row.id, 0),
        ):
            suspended.append(row.id)
    return suspended
