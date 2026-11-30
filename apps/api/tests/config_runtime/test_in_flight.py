"""CF-021 (CF-T13): an item waiting for approval keeps the stricter requirement."""

from dataclasses import replace

import pytest

from vibesoar_api.config_runtime import (
    deciding,
    policy_of,
    stricter_policy,
    stricter_requirement,
    submission_label,
)
from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.state import CODE
from vibesoar_contracts.config import CODE_POLICY_VERSION
from vibesoar_contracts.enums import Role, TicketType
from vibesoar_policy.active import use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, load_compiled
from vibesoar_policy.config.refusals import ConfigRefusedError
from vibesoar_policy.four_eyes import ApprovalStatus, requirement_for_request, status
from vibesoar_policy.model import ApprovalRecord
from vibesoar_policy.policy_set import ApprovalRequirement, ApprovalStep, PolicySet

from .conftest import World

BASE = compile_baseline()
ONE_STEP = ApprovalRequirement(steps=(ApprovalStep(roles=frozenset({Role.APPROVER})),))


def one_step_firewall(policy: PolicySet) -> PolicySet:
    """A candidate with one step for firewall requests (built directly: G4 refuses it)."""
    table = dict(policy.request_requirements)
    table[TicketType.FIREWALL_REQUEST] = ONE_STEP
    return replace(policy, request_requirements=table)


def test_a_waiting_firewall_request_keeps_its_two_steps_after_a_one_step_promotion() -> None:
    submitted = BASE.policy
    assert submitted.request_requirements[TicketType.FIREWALL_REQUEST].approvals_needed == 2
    promoted = one_step_firewall(BASE.policy)
    first = ApprovalRecord(step=1, approver_id="sbrunner", approved=True)
    with use_policy(promoted):
        now = requirement_for_request(TicketType.FIREWALL_REQUEST)
        assert now is not None
        assert now.approvals_needed == 1, "a new request would need one step"
        assert status(now, [first]) is ApprovalStatus.APPROVED
        with deciding(submitted):
            kept = requirement_for_request(TicketType.FIREWALL_REQUEST)
            assert kept is not None
            assert kept.approvals_needed == 2
            assert status(kept, [first]) is ApprovalStatus.PENDING, "still needs step 2"


def test_a_one_step_firewall_candidate_never_loads_anyway() -> None:
    """Defence in depth: G4's floor refuses the candidate before it could be promoted."""
    candidate = CompiledRbac(one_step_firewall(BASE.policy), BASE.attributes)
    with pytest.raises(ConfigRefusedError):
        load_compiled(candidate.to_json())


def test_a_promotion_can_add_steps_to_waiting_items() -> None:
    stricter = one_step_firewall(BASE.policy)
    three = ApprovalRequirement(
        steps=(*BASE.policy.request_requirements[TicketType.JOINER].steps,) * 3
    )
    table = dict(BASE.policy.request_requirements)
    table[TicketType.JOINER] = three
    current = replace(BASE.policy, request_requirements=table)
    merged = stricter_policy(stricter, current)
    assert merged.request_requirements[TicketType.JOINER] is three
    assert merged.request_requirements[TicketType.FIREWALL_REQUEST].approvals_needed == 2
    assert stricter_requirement(ONE_STEP, three) is three
    assert stricter_requirement(three, ONE_STEP) is three
    assert stricter_requirement(ONE_STEP, ONE_STEP) is ONE_STEP


def test_without_a_submission_version_the_current_rules_decide() -> None:
    promoted = one_step_firewall(BASE.policy)
    with use_policy(promoted), deciding(None) as policy:
        assert policy is promoted


def test_the_submission_label_is_the_snapshot_of_the_request() -> None:
    assert submission_label() == CODE_POLICY_VERSION
    with activate(CODE):
        assert submission_label() == "code"


async def test_policy_of_reads_a_stored_version(world: World) -> None:
    world.baseline(BASE)
    async with world.sessions()() as session:
        stored = await policy_of(session, "rbac:1")
        assert stored is not None
        assert stored.to_json() == BASE.policy.to_json()
        assert await policy_of(session, "rbac:9") is None
        assert await policy_of(session, "nonsense") is None
        assert await policy_of(session, None) is None
        code = await policy_of(session, "code")
        assert code is not None
        assert code.to_json() == BASE.policy.to_json()
