"""The activation life cycle (LG11, LAYERS L14, BD-001): upload, owner approval,
activation by a second admin, deactivation at once; every refusal of the policy; one audit
record and no activity entry per step."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import (
    AUDIT_BACKEND_ACTIVATED,
    AUDIT_BACKEND_DEACTIVATED,
    AUDIT_BACKEND_OWNER_APPROVED,
    AUDIT_CONFORMANCE_UPLOADED,
    ConformanceCase,
    ConformanceEnvironment,
    ConformanceReportUpload,
    LayerBackend,
)

from .conftest import (
    BACKEND,
    CONFIGURATION,
    INSTANCE,
    JUSTIFICATION,
    VERSION,
    Caller,
    activity_count,
    body,
    new_id,
    outbox,
    report,
)

BASE = f"/layers/backends/{BACKEND}"
OTHER_CONFIGURATION = "b" * 64


async def upload(
    client: httpx.AsyncClient,
    caller: Caller,
    who: str = "admin1",
    upload_body: ConformanceReportUpload | None = None,
) -> str:
    caller.use(who)
    response = await client.post(f"{BASE}/conformance-reports", json=body(upload_body or report()))
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def approve(
    client: httpx.AsyncClient,
    caller: Caller,
    report_id: str,
    who: str = "sbrunner",
    configuration: str = CONFIGURATION,
) -> httpx.Response:
    caller.use(who)
    return await client.post(
        f"{BASE}/approve-owner",
        json={
            "conformanceReportId": report_id,
            "configurationSha256": configuration,
            "justification": JUSTIFICATION,
            "note": "Reviewed the outsourcing facts and the report",
        },
    )


def activation(report_id: str, approval_id: str, **changes: object) -> dict[str, object]:
    data: dict[str, object] = {
        "conformanceReportId": report_id,
        "adapterVersion": VERSION,
        "configurationSha256": CONFIGURATION,
        "instanceId": INSTANCE,
        "ownerApprovalId": approval_id,
        "justification": JUSTIFICATION,
        "note": "Activated after the owner approval",
        "outsourcingAssessmentConfirmed": True,
    }
    data.update(changes)
    return data


async def activate(
    client: httpx.AsyncClient, caller: Caller, data: dict[str, object], who: str = "admin2"
) -> httpx.Response:
    caller.use(who)
    return await client.post(f"{BASE}/activate", json=data)


async def ready(client: httpx.AsyncClient, caller: Caller) -> tuple[str, str]:
    """A signed report by admin1, approved by sbrunner."""
    report_id = await upload(client, caller)
    approved = await approve(client, caller, report_id)
    assert approved.status_code == 200, approved.text
    return report_id, str(approved.json()["id"])


def reason(response: httpx.Response) -> object:
    return response.json()["details"]["reason"]


async def test_the_whole_life_cycle_writes_one_audit_record_per_step_and_no_activity(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Any platform admin deactivates, the requester included."""
    report_id = await upload(client, caller)
    events = await outbox(session)
    assert [e.event_type for e in events] == [AUDIT_CONFORMANCE_UPLOADED]
    assert events[0].payload["signatureVerified"] is True
    assert events[0].aggregate_type == "layer_backend"

    approved = await approve(client, caller, report_id)
    assert approved.status_code == 200, approved.text
    approval = approved.json()
    assert (approval["approverId"], approval["requestedBy"]) == ("sbrunner", "admin1")
    assert approval["subjectType"] == "layer_backend"
    assert approval["subjectId"] == report_id

    response = await activate(client, caller, activation(report_id, approval["id"]))
    assert response.status_code == 200, response.text
    detail = LayerBackend.model_validate(response.json())
    assert detail.backend.active
    assert detail.backend.configuration_sha256 == CONFIGURATION
    assert detail.activations[0].actor_id == "admin2"
    assert detail.activations[0].requested_by == "admin1"
    assert detail.activations[0].owner_approved_by == "sbrunner"
    assert detail.activations[0].justification == JUSTIFICATION

    the_requester = "admin1"
    caller.use(the_requester)
    response = await client.post(f"{BASE}/deactivate", json={"reason": "Exit test"})
    assert response.status_code == 200, response.text
    assert LayerBackend.model_validate(response.json()).backend.active is False

    caller.use("aweber")
    listed = await client.get("/layers/backends")
    assert listed.status_code == 200
    assert [(b["id"], b["active"]) for b in listed.json()] == [("builtin", True), (BACKEND, False)]

    events = await outbox(session)
    assert [e.event_type for e in events] == [
        AUDIT_CONFORMANCE_UPLOADED,
        AUDIT_BACKEND_OWNER_APPROVED,
        AUDIT_BACKEND_ACTIVATED,
        AUDIT_BACKEND_DEACTIVATED,
    ]
    assert all(e.aggregate_type == "layer_backend" for e in events)
    assert events[1].payload["justification"] == JUSTIFICATION
    assert events[2].payload["justification"] == JUSTIFICATION
    assert events[2].payload["outsourcingAssessmentConfirmed"] is True
    assert events[3].payload["reason"] == "Exit test"
    assert [e.actor_id for e in events] == ["admin1", "sbrunner", "admin2", "admin1"]
    assert await activity_count(session) == 0


async def test_activation_without_a_report_for_the_exact_version_and_hash_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id, approval_id = await ready(client, caller)
    missing = await activate(client, caller, activation(new_id(), approval_id))
    assert (missing.status_code, reason(missing)) == (409, "report_missing")
    version = await activate(
        client, caller, activation(report_id, approval_id, adapterVersion="1.0.1")
    )
    assert (version.status_code, reason(version)) == (409, "report_mismatch")
    hashed = await activate(
        client, caller, activation(report_id, approval_id, configurationSha256=OTHER_CONFIGURATION)
    )
    assert (hashed.status_code, reason(hashed)) == (409, "report_mismatch")


async def test_a_failed_or_unsigned_or_ci_report_never_activates(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A report uploaded while the API cannot read the key is stored unverified."""
    failed = await upload(
        client, caller, upload_body=report(failed=(ConformanceCase.PURGE_EFFECTIVE,))
    )
    approved = await approve(client, caller, failed)
    assert (approved.status_code, reason(approved)) == (409, "report_failed")

    ci = await upload(client, caller, upload_body=report(environment=ConformanceEnvironment.CI))
    assert reason(await approve(client, caller, ci)) == "report_unsigned"

    caller.key = None
    unsigned = await upload(client, caller)
    caller.key = b"layers-api-test-key-0123456789abcdef"
    detail = await client.get(BASE)
    stored = {r["id"]: r for r in detail.json()["reports"]}
    assert stored[unsigned]["signatureVerified"] is False
    assert reason(await approve(client, caller, unsigned)) == "report_unsigned"


async def test_activation_without_owner_approval_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id = await upload(client, caller)
    response = await activate(client, caller, activation(report_id, new_id()))
    assert (response.status_code, reason(response)) == (409, "owner_approval_missing")
    other_report, other_approval = await ready(client, caller)
    del other_report
    crossed = await activate(client, caller, activation(report_id, other_approval))
    assert (crossed.status_code, reason(crossed)) == (409, "owner_approval_missing")


async def test_a_deactivated_backend_needs_a_new_owner_approval(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """LY-040: an owner approval is good for one activation only. After a deactivation the
    same report and approval are refused (``owner_approval_used``), by any admin; a new
    owner approval of the same report activates again."""
    report_id, approval_id = await ready(client, caller)
    assert (await activate(client, caller, activation(report_id, approval_id))).status_code == 200
    caller.use("admin1")
    stopped = await client.post(
        f"{BASE}/deactivate",
        json={"reason": "Incident at the provider", "justification": JUSTIFICATION},
    )
    assert stopped.status_code == 200
    for who in ("admin2", "adminowner"):
        again = await activate(client, caller, activation(report_id, approval_id), who=who)
        assert (again.status_code, reason(again)) == (409, "owner_approval_used")
    activated = [e for e in await outbox(session) if e.event_type == AUDIT_BACKEND_ACTIVATED]
    assert len(activated) == 1

    fresh = await approve(client, caller, report_id, who="adminowner")
    assert fresh.status_code == 200, fresh.text
    response = await activate(client, caller, activation(report_id, str(fresh.json()["id"])))
    assert response.status_code == 200, response.text
    assert LayerBackend.model_validate(response.json()).backend.active


async def test_activation_by_the_requester_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id, approval_id = await ready(client, caller)
    response = await activate(client, caller, activation(report_id, approval_id), who="admin1")
    assert (response.status_code, reason(response)) == (409, "own_request")


async def test_activation_without_a_justification_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id, approval_id = await ready(client, caller)
    data = activation(report_id, approval_id)
    del data["justification"]
    assert (await activate(client, caller, data)).status_code == 422
    short = await activate(client, caller, activation(report_id, approval_id, justification="ok"))
    assert short.status_code == 422


async def test_activation_without_the_outsourcing_assessment_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The confirmation is never inferred, not even from the justification's text."""
    report_id, approval_id = await ready(client, caller)
    unconfirmed = activation(report_id, approval_id, outsourcingAssessmentConfirmed=False)
    response = await activate(client, caller, unconfirmed)
    assert (response.status_code, reason(response)) == (409, "outsourcing_assessment_missing")
    absent = activation(report_id, approval_id)
    del absent["outsourcingAssessmentConfirmed"]
    response = await activate(client, caller, absent)
    assert (response.status_code, reason(response)) == (409, "outsourcing_assessment_missing")
    assert AUDIT_BACKEND_ACTIVATED not in [e.event_type for e in await outbox(session)]


async def test_the_owner_approval_needs_the_owner_group_and_not_the_requester(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id = await upload(client, caller, who="adminowner")
    own = await approve(client, caller, report_id, who="adminowner")
    assert (own.status_code, reason(own)) == (409, "owner_conflict")
    elsewhere = await approve(client, caller, report_id, who="hfrei")
    assert (elsewhere.status_code, reason(elsewhere)) == (409, "owner_not_in_team")
    analyst = await approve(client, caller, report_id, who="rkeller")
    assert (analyst.status_code, reason(analyst)) == (403, "no_rule")
    other_hash = await approve(client, caller, report_id, configuration=OTHER_CONFIGURATION)
    assert (other_hash.status_code, reason(other_hash)) == (409, "report_mismatch")
    first = await approve(client, caller, report_id)
    assert first.status_code == 200
    again = await approve(client, caller, report_id)
    assert (again.status_code, reason(again)) == (409, "already_approved")


async def test_the_owner_approver_cannot_activate(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id = await upload(client, caller)
    caller.use("adminowner")
    approved = await approve(client, caller, report_id, who="adminowner")
    assert approved.status_code == 200
    response = await activate(
        client, caller, activation(report_id, str(approved.json()["id"])), who="adminowner"
    )
    assert (response.status_code, reason(response)) == (409, "owner_conflict")


async def test_uploads_are_checked(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("admin1")
    builtin = await client.post(
        "/layers/backends/builtin/conformance-reports", json=body(report(backend_id="builtin"))
    )
    assert (builtin.status_code, reason(builtin)) == (409, "builtin_backend")
    other = await client.post(
        f"{BASE}/conformance-reports", json=body(report(backend_id="databricks"))
    )
    assert (other.status_code, reason(other)) == (409, "report_mismatch")
    signed = report()
    first = await client.post(f"{BASE}/conformance-reports", json=body(signed))
    assert first.status_code == 201
    again = await client.post(f"{BASE}/conformance-reports", json=body(signed))
    assert (again.status_code, reason(again)) == (409, "already_uploaded")
    caller.use("slead")
    lead = await client.post(f"{BASE}/conformance-reports", json=body(report()))
    assert (lead.status_code, reason(lead)) == (403, "no_rule")


async def test_deactivation_is_immediate_and_needs_an_active_backend(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("admin1")
    idle = await client.post(f"{BASE}/deactivate", json={"reason": "nothing to stop"})
    assert (idle.status_code, reason(idle)) == (409, "not_active")
    builtin = await client.post("/layers/backends/builtin/deactivate", json={"reason": "no"})
    assert (builtin.status_code, reason(builtin)) == (409, "builtin_backend")

    report_id, approval_id = await ready(client, caller)
    assert (await activate(client, caller, activation(report_id, approval_id))).status_code == 200
    again = await activate(client, caller, activation(report_id, approval_id))
    assert (again.status_code, reason(again)) == (409, "already_active")

    caller.use("slead")
    lead = await client.post(f"{BASE}/deactivate", json={"reason": "a lead cannot"})
    assert (lead.status_code, reason(lead)) == (403, "no_rule")

    caller.use("admin2")
    stopped = await client.post(
        f"{BASE}/deactivate",
        json={"reason": "Incident at the provider", "justification": JUSTIFICATION},
    )
    assert stopped.status_code == 200
    detail = LayerBackend.model_validate(stopped.json())
    assert detail.backend.active is False
    assert detail.activations[0].kind.value == "deactivate"
    events = [e for e in await outbox(session) if e.event_type == AUDIT_BACKEND_DEACTIVATED]
    assert len(events) == 1
    assert events[0].payload["justification"] == JUSTIFICATION
