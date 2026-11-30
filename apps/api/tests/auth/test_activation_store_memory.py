"""The in-memory activation store keeps the same rules as the database store."""

from datetime import timedelta

from vibesoar_api.auth.activations import (
    ACTIVATED,
    DEACTIVATED,
    EXPIRED,
    REFUSED,
    ActivationRequest,
    Decide,
    HistoryQuery,
    InMemoryRoleActivationStore,
    OpenActivation,
    roles_of,
)
from vibesoar_api.auth.sessions import AuthSession
from vibesoar_contracts.enums import Classification, Role
from vibesoar_policy.roles import ActivationCheck, check_activation

from .fakes import START

ELIGIBLE = frozenset({Role.EMPLOYEE, Role.APPROVER, Role.AUDITOR})


def _session(session_id: str) -> AuthSession:
    return AuthSession(
        session_id=session_id,
        subject="sub",
        user_id="msteiner",
        display_name="M. Steiner",
        eligible_roles=ELIGIBLE,
        group_ids=frozenset(),
        max_classification=Classification.CONFIDENTIAL,
        mfa_methods=("otp",),
        created_at=START,
        last_seen_at=START,
        step_up_at=START,
    )


def _decide(role: Role) -> Decide:
    def decide(active: frozenset[Role], elsewhere: frozenset[Role]) -> ActivationCheck:
        return check_activation(
            role,
            eligible=ELIGIBLE,
            active=active,
            duration=timedelta(hours=1),
            step_up_at=START,
            now=START,
            elsewhere=elsewhere,
        )

    return decide


async def test_the_memory_store_follows_the_rules() -> None:
    """A conflicting default in the second browser is skipped and a conflicting activation
    refused; once the first browser is gone, its approver row closes (``session_ended``)
    and the switch goes through."""
    store = InMemoryRoleActivationStore()
    first = _session("00000000-0000-4000-8000-000000000001")
    second = _session("00000000-0000-4000-8000-000000000002")
    both = frozenset({first.session_id, second.session_id})
    end = START + timedelta(hours=1)

    opened = await store.open_default(first, Role.APPROVER, end, START, both)
    assert isinstance(opened, OpenActivation)
    conflicting_default = await store.open_default(second, Role.AUDITOR, end, START, both)
    assert conflicting_default is None
    request = ActivationRequest(Role.AUDITOR, end, "Quarterly review")
    refused = await store.activate(second, request, START, _decide(Role.AUDITOR), both)
    assert isinstance(refused, ActivationCheck)
    assert refused.conflicts == {Role.APPROVER}
    await store.record_refusal(second, Role.AUDITOR, "role_conflict", START)
    first_browser_gone = frozenset({second.session_id})
    allowed = await store.activate(
        second, request, START, _decide(Role.AUDITOR), first_browser_gone
    )
    assert isinstance(allowed, OpenActivation)
    current = await store.current(second, START)
    assert roles_of(second, current, START) == {Role.EMPLOYEE, Role.AUDITOR}
    assert await store.deactivate(second, Role.AUDITOR, START) is not None
    assert await store.deactivate(second, Role.AUDITOR, START) is None

    again = await store.activate(
        second, request, START, _decide(Role.AUDITOR), frozenset({second.session_id})
    )
    assert isinstance(again, OpenActivation)
    later = START + timedelta(hours=2)
    assert await store.current(second, later) == ()
    assert await store.sweep(later) == 0
    assert await store.end_session(second, later, "msteiner") == 0
    types = [e.event_type for e in store.events]
    approver_in_first_browser = ACTIVATED
    approver_ended_with_first_browser = DEACTIVATED
    assert types == [
        approver_in_first_browser,
        REFUSED,
        approver_ended_with_first_browser,
        ACTIVATED,
        DEACTIVATED,
        ACTIVATED,
        EXPIRED,
    ]
    history = await store.history(HistoryQuery("msteiner", False, None, 10), later)
    roles_with_the_same_start_time = sorted(h.role for h in history)
    assert roles_with_the_same_start_time == [Role.APPROVER, Role.AUDITOR, Role.AUDITOR]
    active = await store.history(HistoryQuery(None, True, None, 10), later)
    assert active == []
