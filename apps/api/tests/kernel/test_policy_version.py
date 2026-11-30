"""CF-001 (ADR 0017): every outbox event, and so every audit record, names the RBAC
version in force (``policyVersion``). Until CF-021 the rules are the code tables, so the
version is ``"code"``; whatever a module writes is overwritten."""

from sqlalchemy.orm import Session, UOWTransaction

from vibesoar_api.kernel.events import (
    _stamp_policy_version,
    bind_actor,
    bind_policy_version,
    current_policy_version,
    unbind_actor,
    unbind_policy_version,
)
from vibesoar_contracts.config import CODE_POLICY_VERSION, POLICY_VERSION_KEY
from vibesoar_db.models import OutboxEvent


def _event(actor: str | None, payload: dict[str, object]) -> OutboxEvent:
    return OutboxEvent(
        event_type="probe.changed",
        aggregate_type="probe",
        aggregate_id="1",
        actor_id=actor,
        payload=payload,
    )


def test_every_new_event_gets_the_version_and_none_can_claim_another() -> None:
    session = Session()
    own = _event("rkeller", {"x": 1})
    other = _event("vibesoar", {POLICY_VERSION_KEY: "7"})
    actorless = _event(None, {})
    session.add_all([own, other, actorless])
    token = bind_actor("rkeller", ["analyst_l2"])
    try:
        _stamp_policy_version(session, UOWTransaction(session), None)
    finally:
        unbind_actor(token)
    assert own.payload == {"x": 1, POLICY_VERSION_KEY: CODE_POLICY_VERSION}
    assert other.payload == {POLICY_VERSION_KEY: CODE_POLICY_VERSION}
    assert actorless.payload == {POLICY_VERSION_KEY: CODE_POLICY_VERSION}


def test_a_bound_version_is_stamped_and_reset() -> None:
    assert current_policy_version() == "code"
    session = Session()
    event = _event(None, {})
    session.add(event)
    token = bind_policy_version("2")
    try:
        _stamp_policy_version(session, UOWTransaction(session), None)
        assert current_policy_version() == "2"
    finally:
        unbind_policy_version(token)
    assert event.payload == {POLICY_VERSION_KEY: "2"}
    assert current_policy_version() == "code"


def test_outside_a_request_or_task_nothing_is_stamped_yet() -> None:
    """No caller and no version bound: left for CF-021, which binds every request."""
    session = Session()
    event = _event("vibesoar", {"y": 2})
    session.add(event)
    _stamp_policy_version(session, UOWTransaction(session), None)
    assert event.payload == {"y": 2}
