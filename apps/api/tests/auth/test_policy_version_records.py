"""CF-001 (ADR 0017): every audit record a request writes carries ``policyVersion``.

A signed-in browser against a scratch database: a module's event, a role activation and
deactivation and an audited CID read all reach the audit trail with the RBAC version in
force, ``"code"`` until CF-021 loads versioned rules. The session middleware binds the
caller, and with it the version; the sign-in runs before that and is covered once CF-021
binds every request (unit tests of the hook: ``tests/kernel/test_policy_version.py``)."""

from vibesoar_api.kernel.events import ACTOR_ROLES_KEY
from vibesoar_contracts.config import POLICY_VERSION_KEY
from vibesoar_db.models import AuditRecord

from .roles_db import RolesWorld


def _payload(record: AuditRecord) -> dict[str, object]:
    details = record.details
    assert isinstance(details, dict)
    payload = details["payload"]
    assert isinstance(payload, dict)
    return payload


async def test_every_audit_record_of_a_request_carries_the_policy_version(
    world: RolesWorld,
) -> None:
    await world.login()
    signed_in = world.audit()
    world.start_seq = max((r.seq for r in signed_in), default=world.start_seq)
    assert (await world.client.post("/probe/change")).status_code == 200
    assert (await world.activate("analyst_l1", durationMinutes=15)).status_code == 200
    assert (await world.client.post("/probe/cid-read")).status_code == 200
    assert (await world.client.delete("/api/v1/me/roles/analyst_l1")).status_code == 200
    records = world.audit()
    assert {r.action for r in records} >= {
        "probe.changed",
        "role.activated",
        "role.deactivated",
        "activity.read",
    }
    for record in records:
        assert _payload(record)[POLICY_VERSION_KEY] == "code", record.action
    (change,) = [r for r in records if r.action == "probe.changed"]
    assert _payload(change)[ACTOR_ROLES_KEY] == ["analyst_l2", "employee"]


async def test_a_module_cannot_claim_another_policy_version(world: RolesWorld) -> None:
    """The probe's event brings no version; a module that brought one would be overwritten
    (``tests/kernel/test_policy_version.py``). The sign-in itself runs before the session
    binds its caller: its records carry the version once CF-021 binds every request."""
    await world.login()
    world.start_seq = max((r.seq for r in world.audit()), default=world.start_seq)
    assert (await world.client.post("/probe/change")).status_code == 200
    (change,) = world.audit("probe.changed")
    assert _payload(change)[POLICY_VERSION_KEY] == "code"
