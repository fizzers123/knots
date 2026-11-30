"""Approvals in flight keep the stricter requirement (ADR 0017, CF-T13).

A request or action run records ``policyVersion`` when it enters
``waiting_for_approval`` (``tickets.policy_version``, ``action_runs.policy_version``,
:func:`submission_label`). Its decision then runs under :func:`stricter_policy` of the
version at submission and the one in force now: per request type, risk class and fixed
requirement, the one with more steps. A promotion can add steps to items already
waiting, but never remove them. At an equal number of steps the current one decides.
"""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import CODE_POLICY_VERSION, COMPILED_STATUSES
from vibesoar_db.models import ConfigVersion
from vibesoar_policy.active import active_policy, use_policy
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.config.domains import rbac_value
from vibesoar_policy.policy_set import ApprovalRequirement, PolicySet

from .context import current_snapshot
from .state import DOMAIN, parse_label
from .verify import LoadRefusedError, verify_compiled


def submission_label() -> str:
    """The ``policyVersion`` to store when an item enters ``waiting_for_approval``."""
    snapshot = current_snapshot()
    return CODE_POLICY_VERSION if snapshot is None else snapshot.label


def stricter_requirement(
    submitted: ApprovalRequirement, current: ApprovalRequirement
) -> ApprovalRequirement:
    return submitted if submitted.approvals_needed > current.approvals_needed else current


def _stricter_table[K](
    submitted: Mapping[K, ApprovalRequirement], current: Mapping[K, ApprovalRequirement]
) -> dict[K, ApprovalRequirement]:
    table = dict(current)
    for key, then in submitted.items():
        table[key] = then if key not in table else stricter_requirement(then, table[key])
    return table


def stricter_policy(submitted: PolicySet, current: PolicySet) -> PolicySet:
    """``current`` with every approval requirement at least as strict as ``submitted``."""
    return replace(
        current,
        action_requirements=_stricter_table(
            submitted.action_requirements, current.action_requirements
        ),
        request_requirements=_stricter_table(
            submitted.request_requirements, current.request_requirements
        ),
        routed_requirements=_stricter_table(
            submitted.routed_requirements, current.routed_requirements
        ),
        access_session_requirement=stricter_requirement(
            submitted.access_session_requirement, current.access_session_requirement
        ),
        reclassify_downgrade_requirement=stricter_requirement(
            submitted.reclassify_downgrade_requirement, current.reclassify_downgrade_requirement
        ),
        platform_requirement=stricter_requirement(
            submitted.platform_requirement, current.platform_requirement
        ),
    )


async def policy_of(session: AsyncSession, label: str | None) -> PolicySet | None:
    """The ``PolicySet`` of a stored ``policyVersion``. ``code`` is the shipped baseline;
    ``None`` (an item submitted before CF-021) and an unknown or unverifiable version give
    ``None``: the caller then decides with the current rules only."""
    if label is None:
        return None
    if label == CODE_POLICY_VERSION:
        return compile_baseline().policy
    number = parse_label(label)
    if number is None:
        return None
    row = (
        await session.execute(
            select(ConfigVersion.compiled, ConfigVersion.compiled_sha256).where(
                ConfigVersion.domain == DOMAIN,
                ConfigVersion.version == number,
                ConfigVersion.status.in_(COMPILED_STATUSES),
            )
        )
    ).first()
    if row is None:
        return None
    try:
        compiled, _ = verify_compiled(row.compiled, row.compiled_sha256, row.compiled_sha256)
    except LoadRefusedError:
        return None
    return rbac_value(compiled).policy


@contextmanager
def deciding(submitted: PolicySet | None) -> Iterator[PolicySet]:
    """Decide an item in flight under the stricter of its submission rules and now."""
    current = active_policy()
    policy = current if submitted is None else stricter_policy(submitted, current)
    with use_policy(policy):
        yield policy
