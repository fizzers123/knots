"""Point in time (C13): the version in force at a time, and "could person X do Y on item
Z at time T".

- **The version** is the last row of ``config_activations`` (append-only) at or before
  ``at``: a promotion, a rollback, the baseline or break-glass.
- **The decision** is the pure policy (``vibesoar_policy.can``) under that version's
  compiled value as it was in force: its stored canonical JSON must hash to
  ``compiled_sha256`` (409 ``hash_mismatch`` otherwise), and it is **not** held to
  today's guardrails, because the question is what those rules allowed then. The
  person is a subject built from the directory facts KNOTS recorded by then
  (``directory.facts_at``): every role set they could hold under that version (eligible
  roles without a conflict), their IdP groups and clearance, no per-ticket grants (those
  are not directory facts). An action is allowed when one of the role sets allows it; the
  answer names the least privileged such set, otherwise the reason of the first set.
- **The work item** is as KNOTS holds it today (type, state, team, classification,
  requester, provenance links): ``itemFactsAt`` says so. The caller must read it under
  PROD now, otherwise 404, as for the simulation (never an oracle).

A decision here is never a PROD authorization, so it is not in the shadow counts.
"""

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import store
from vibesoar_api.config.views import activation_of, compiled_text
from vibesoar_api.config_evidence.directory import facts_at
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import require_readable
from vibesoar_contracts.config import (
    AccessAsOf,
    AsOfDecision,
    AsOfDirectoryFacts,
    ConfigAsOf,
    ConfigAsOfQuery,
    ConfigDomainId,
)
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_db import models as db
from vibesoar_policy import Action, Actor, Resource, can, use_policy
from vibesoar_policy.config.compiled import CompiledRbac, CompiledSnapshot
from vibesoar_policy.config.impact import TICKET_ACTIONS, role_sets


async def activation_at(
    session: AsyncSession, domain: ConfigDomainId, at: datetime
) -> db.ConfigActivation | None:
    return await session.scalar(
        select(db.ConfigActivation)
        .where(db.ConfigActivation.domain == domain, db.ConfigActivation.activated_at <= at)
        .order_by(db.ConfigActivation.activated_at.desc(), db.ConfigActivation.id.desc())
        .limit(1)
    )


def compiled_then(row: db.ConfigVersion) -> CompiledRbac:
    """The version's compiled value as it was in force, its hash checked."""
    text = compiled_text(row)
    if text is None or not store.compiled_ok(row):
        raise store.conflict(
            "The compiled value of the version cannot be verified", "hash_mismatch"
        )
    try:
        return CompiledRbac.from_snapshot(CompiledSnapshot.model_validate_json(text))
    except ValueError:
        raise store.conflict(
            "The compiled value of the version cannot be read", "not_compiled"
        ) from None


def actions_of(query: ConfigAsOfQuery) -> tuple[Action, ...]:
    """The action asked, or every work item action. 422 for another one."""
    if query.action is None:
        return TICKET_ACTIONS
    known = {a.value: a for a in TICKET_ACTIONS}
    action = known.get(query.action)
    if action is None:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "Not an action on a work item",
            {"reason": "not_a_ticket_action"},
        )
    return (action,)


def decide(
    compiled: CompiledRbac,
    facts: AsOfDirectoryFacts,
    resource: Resource,
    actions: tuple[Action, ...],
) -> list[AsOfDecision]:
    """Pure: each action under ``compiled`` for the person of ``facts``."""
    sets = role_sets(compiled, frozenset(facts.eligible_roles))
    order = {r: n for n, r in enumerate(compiled.policy.role_order)}
    decisions: list[AsOfDecision] = []
    with use_policy(compiled.policy):
        for action in actions:
            allowed_by: frozenset[Role] | None = None
            reasons: list[str] = []
            for roles in sets:
                actor = Actor(
                    user_id=facts.user_id,
                    roles=roles,
                    group_ids=frozenset(facts.group_ids),
                    max_classification=facts.clearance,
                )
                decision = can(actor, action, resource)
                reasons.append(decision.reason.value)
                if decision.allowed:
                    allowed_by = roles
                    break
            decisions.append(
                AsOfDecision(
                    action=action.value,
                    allowed=allowed_by is not None,
                    reason=reasons[-1] if allowed_by is not None else (reasons or ["no_rule"])[0],
                    role_set=sorted(allowed_by or (), key=lambda r: (order.get(r, 99), r.value)),
                )
            )
    return decisions


async def as_of(
    session: AsyncSession,
    principal: Principal,
    domain: ConfigDomainId,
    query: ConfigAsOfQuery,
    now: datetime,
) -> ConfigAsOf:
    """``getConfigAsOf``. The caller's right to ask about a person is checked before.

    Who could do what is a question of the access rules only (FT-040): another domain is
    ``not_applicable``. The work item is the caller's own read under PROD (this request's
    policy and row security)."""
    activation = await activation_at(session, domain, query.at)
    if activation is None:
        return ConfigAsOf(domain=domain, at=query.at)
    row = await session.get(db.ConfigVersion, activation.version_id)
    if row is None or row.compiled_sha256 is None:
        raise store.conflict("The version in force has no compiled value", "not_compiled")
    numbers = await store.numbers(session, domain)
    access: AccessAsOf | None = None
    if query.user_id is not None and query.ticket_id is not None:
        if domain is not ConfigDomainId.RBAC:
            raise store.conflict("Only the access rules decide access", "not_applicable")
        actions = actions_of(query)
        resource = (await require_readable(session, principal, query.ticket_id, now)).resource
        facts = await facts_at(session, query.user_id, query.at)
        compiled = compiled_then(row)
        access = AccessAsOf(
            user_id=query.user_id,
            ticket_id=query.ticket_id,
            facts=facts,
            decisions=decide(compiled, facts, resource, actions),
            item_facts_at=now,
        )
    return ConfigAsOf(
        domain=domain,
        at=query.at,
        version=row.version,
        compiled_sha256=row.compiled_sha256,
        activation=activation_of(activation, numbers),
        access=access,
    )
