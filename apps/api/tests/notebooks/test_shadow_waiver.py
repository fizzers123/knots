"""AN-048: the audited waiver of the read shadow of a Bronze version that changes its
endpoint (ADR 0018 K7, amendment of 2026-11-20), through the routes.

The intake notebook ``bronze-defender-xdr`` continues the ``defender-xdr`` definition in
PROD (ND13). The changed version reads at another API root
(``/graph/defender-xdr/beta/security``), so on PROD's endpoint its shadow never fills: the
gate answers ``shadow_insufficient`` until a second platform admin approves a waiver."""

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks import waivers
from vibesoar_contracts.connector_content import ConnectorShadowStatus, ConnectorVersionStatus
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
    AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
)
from vibesoar_db import models as db

from .conftest import Caller, Repo, outbox_count, outbox_since, records_and_notes
from .content import DET, INTAKE, manifest_text
from .helpers import (
    Json,
    connector_row,
    detail,
    nb,
    pass_scenarios,
    pass_tests,
    promote,
    registered,
    sync,
    to_test,
)

OLD_ROOT = "basePaths: { source: /graph/defender-xdr/v1.0/security }"
NEW_ROOT = "basePaths: { source: /graph/defender-xdr/beta/security }"
REASON = (
    "The intake moves to the product's **beta** API root.\n\n"
    "- On PROD's endpoint the candidate is refused, so its shadow cannot fill.\n"
    "- Bank change CHG-60016. <script>alert(1)</script>"
)
NOTE = "Reviewed the TEST scenarios at the new API root and the [diff](javascript:alert(1))."


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


def _waivers(number: int) -> str:
    return f"{nb(INTAKE)}/versions/{number}/shadow-waivers"


async def _changed_endpoint(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> int:
    repo.write(f"{DET}/capability.yaml", manifest_text(OLD_ROOT, NEW_ROOT).encode())
    repo.commit("the intake reads the beta API root")
    moving_the_root = registered(await sync(client), INTAKE)[-1]
    return await to_test(client, session, caller, INTAKE, number=moving_the_root)


async def _eligibility(client: httpx.AsyncClient, number: int) -> Json:
    response = await client.get(_waivers(number))
    assert response.status_code == 200, response.text
    found: Json = response.json()
    return found


async def _request(
    client: httpx.AsyncClient, number: int, reason: str = REASON, **overrides: object
) -> httpx.Response:
    eligibility = (await _eligibility(client, number))["eligibility"]
    assert isinstance(eligibility, dict)
    endpoints = eligibility.get("endpoints") or {
        "prodSha256": "0" * 64,
        "candidateSha256": "1" * 64,
    }
    body: dict[str, object] = {
        "reason": reason,
        "prodVersion": eligibility.get("prodVersion") or 1,
        "prodEndpointSha256": endpoints["prodSha256"],
        "candidateEndpointSha256": endpoints["candidateSha256"],
        **overrides,
    }
    return await client.post(_waivers(number), json=body)


async def _decide(
    client: httpx.AsyncClient, number: int, waiver_id: str, decision: str = "approve"
) -> httpx.Response:
    return await client.post(
        f"{_waivers(number)}/{waiver_id}/decision", json={"decision": decision, "note": NOTE}
    )


async def test_a_version_that_changes_its_endpoint_is_promoted_after_an_approved_waiver(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """The reason's markdown is sanitised: the emphasis stays, the script never, and a
    ``javascript:`` link stays text (markdown-it's link check, then nh3). The approval ends
    the candidate's shadow on the PROD instance (the worker stops). The gate says "read
    shadow waived", never "no PROD yet", and the requester never promotes on their own
    waiver (NFR-05). The record: one audit record per request and per decision, no activity
    entry (BD-001), with the reason's and the note's hash, never their text or an endpoint
    value. The evidence: "read shadow waived", the reason and both people."""
    number = await _changed_endpoint(client, session, caller, repo)
    caller.use("admin2")
    early = await promote(client, INTAKE, number, [])
    assert (early.status_code, _reason(early)) == (409, "shadow_insufficient")

    caller.use("admin3")
    listed = await _eligibility(client, number)
    eligibility = listed["eligibility"]
    assert isinstance(eligibility, dict)
    assert eligibility["applicable"] is True
    assert eligibility["endpoints"]["apiRootChanged"] is True
    assert eligibility["endpoints"]["instanceChanged"] is False
    before = await outbox_count(session)
    requested = await _request(client, number)
    assert requested.status_code == 201, requested.text
    waiver = requested.json()
    assert (waiver["status"], waiver["requestedBy"], waiver["binding"]) == (
        "requested",
        "admin3",
        True,
    )
    assert "<strong>beta</strong>" in waiver["reasonHtml"]
    assert "<script" not in waiver["reasonHtml"]

    caller.use("admin2")
    still = await promote(client, INTAKE, number, [])
    assert (still.status_code, _reason(still)) == (409, "shadow_insufficient")
    row = await connector_row(session, INTAKE, number)
    running = await session.scalar(
        select(db.ConnectorShadowRun.id).where(
            db.ConnectorShadowRun.version_id == row.id,
            db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
        )
    )
    assert running is not None
    approved = await _decide(client, number, waiver["id"])
    assert approved.status_code == 200, approved.text
    shown = approved.json()
    assert (shown["status"], shown["decidedBy"]) == ("approved", "admin2")
    assert "href=" not in shown["decisionNoteHtml"]
    ended = await session.scalar(
        select(db.ConnectorShadowRun.status).where(db.ConnectorShadowRun.id == running)
    )
    assert ended is ConnectorShadowStatus.ABORTED

    gate = (await client.get(f"{nb(INTAKE)}/versions/{number}/promotion-gate")).json()
    assert gate["allowed"] is True
    [shadow] = [c for c in gate["checks"] if c["name"] == "shadow"]
    assert shadow["passed"] is True
    assert shadow.get("waived", False) is False
    assert shadow["waiver"] == {
        "id": waiver["id"],
        "requestedBy": "admin3",
        "approvedBy": "admin2",
        "approvedAt": shown["decidedAt"],
    }
    caller.use("admin3")
    own = await promote(client, INTAKE, number, [])
    assert (own.status_code, _reason(own)) == (403, "own_waiver_request")
    caller.use("admin2")
    ok = await promote(client, INTAKE, number, [])
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "in_prod"

    events = [
        e
        for e in await outbox_since(session, before)
        if e.event_type
        in (AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED, AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED)
    ]
    assert [e.event_type for e in events] == [
        AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
        AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
    ]
    assert await records_and_notes(session, events) == [
        (AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED, 0, 1),
        (AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED, 0, 1),
    ]
    requested_event, decided_event = events
    assert requested_event.payload["reasonSha256"] == waivers.sha256(REASON)
    assert decided_event.payload["noteSha256"] == waivers.sha256(NOTE)
    assert decided_event.payload["abortedShadowRunIds"] == [str(running)]
    for event in events:
        text = str(event.payload)
        assert "beta API root" not in text
        assert "Reviewed the TEST" not in text
        assert "/graph/defender-xdr" not in text

    caller.use("aweber")
    evidence = (await client.get(f"{nb(INTAKE)}/versions/{number}/evidence")).json()
    [recorded] = evidence["shadowWaivers"]
    assert (recorded["status"], recorded["requestedBy"], recorded["decidedBy"]) == (
        "approved",
        "admin3",
        "admin2",
    )
    assert recorded["reason"] == REASON
    [passed_on] = [c for c in evidence["gate"]["checks"] if c["name"] == "shadow"]
    assert passed_on["waiver"]["id"] == waiver["id"]


async def test_no_waiver_for_an_unchanged_endpoint(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    """A refusal writes nothing."""
    number = await to_test(client, session, caller, INTAKE)
    caller.use("admin3")
    eligibility = (await _eligibility(client, number))["eligibility"]
    assert isinstance(eligibility, dict)
    assert (eligibility["applicable"], eligibility["refusal"]) == (False, "endpoint_unchanged")
    assert eligibility.get("endpoints") is None
    before = await outbox_count(session)
    refused = await _request(client, number)
    assert (refused.status_code, _reason(refused)) == (409, "endpoint_unchanged")
    assert await outbox_count(session) == before


@pytest.mark.parametrize(
    "reason",
    ["", "   ", "Too short.", "A reason that is long enough \x07 but has a bell."],
    ids=["empty", "blank", "short", "control-character"],
)
async def test_a_request_without_a_valid_reason_is_refused(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
    reason: str,
) -> None:
    number = await _changed_endpoint(client, session, caller, repo)
    caller.use("admin3")
    refused = await _request(client, number, reason)
    assert refused.status_code == 422, refused.text
    missing = await client.post(_waivers(number), json={"prodVersion": 1})
    assert missing.status_code == 422


async def test_the_requester_and_an_admin_on_their_own_change_never_approve(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """admin1 authored and deployed the version: never their own change (NFR-05). A second
    request of the same binding is refused while one is open."""
    number = await _changed_endpoint(client, session, caller, repo)
    caller.use("admin3")
    waiver = (await _request(client, number)).json()
    before = await outbox_count(session)
    own = await _decide(client, number, waiver["id"])
    assert (own.status_code, _reason(own)) == (403, "own_waiver_request")
    caller.use("admin1")
    author = await _decide(client, number, waiver["id"])
    assert (author.status_code, _reason(author)) == (403, "own_commit")
    caller.use("pfrei")
    lead = await _decide(client, number, waiver["id"])
    assert (lead.status_code, _reason(lead)) == (403, "no_rule")
    assert await outbox_count(session) == before
    caller.use("admin2")
    twice = await _request(client, number)
    assert (twice.status_code, _reason(twice)) == (409, "waiver_exists")
    rejected = await _decide(client, number, waiver["id"], "reject")
    assert rejected.status_code == 200, rejected.text
    again = await _decide(client, number, waiver["id"])
    assert (again.status_code, _reason(again)) == (409, "waiver_decided")
    gate = await promote(client, INTAKE, number, [])
    assert (gate.status_code, _reason(gate)) == (409, "shadow_insufficient")


async def test_the_deployer_never_approves(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    repo.write(f"{DET}/capability.yaml", manifest_text(OLD_ROOT, NEW_ROOT).encode())
    repo.commit("the intake reads the beta API root")
    number = registered(await sync(client), INTAKE)[-1]
    number = await to_test(client, session, caller, INTAKE, number=number, deployer="admin3")
    caller.use("admin2")
    waiver = (await _request(client, number)).json()
    caller.use("admin3")
    deployer = await _decide(client, number, waiver["id"])
    assert (deployer.status_code, _reason(deployer)) == (403, "own_deployment")


async def test_a_waiver_no_longer_counts_once_the_endpoint_changes_again(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``connectors`` version in TEST that moves the instance changes the pair after the
    approval: the gate refuses ``shadow_waiver_stale`` and names the waiver."""
    number = await _changed_endpoint(client, session, caller, repo)
    caller.use("admin3")
    waiver = (await _request(client, number)).json()
    caller.use("admin2")
    assert (await _decide(client, number, waiver["id"])).status_code == 200
    assert (await client.get(f"{nb(INTAKE)}/versions/{number}/promotion-gate")).json()["allowed"]

    async def moved(session: AsyncSession, source_id: str) -> tuple[str, str]:
        del session, source_id
        return waivers.ENV_INSTANCE, "https://xdr.bank.example/"

    monkeypatch.setattr(waivers, "instances", moved)
    stale = await promote(client, INTAKE, number, [])
    assert (stale.status_code, _reason(stale)) == (409, "shadow_waiver_stale")
    [shadow] = [c for c in stale.json()["details"]["gate"]["checks"] if c["name"] == "shadow"]
    assert shadow["waiver"]["id"] == waiver["id"]
    listed = (await client.get(_waivers(number))).json()
    assert listed["waivers"][0]["binding"] is False
    assert listed["eligibility"]["endpoints"]["instanceChanged"] is True


async def test_a_waiver_no_longer_counts_after_a_new_deployment(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """A new deployment of the same version (as after another version took TEST), with its
    new TEST pipeline run: the old waiver is stale, and a new waiver of the new deployment
    may be requested."""
    number = await _changed_endpoint(client, session, caller, repo)
    caller.use("admin3")
    waiver = (await _request(client, number)).json()
    caller.use("admin2")
    assert (await _decide(client, number, waiver["id"])).status_code == 200
    row = await connector_row(session, INTAKE, number)
    assert row.deployed_at is not None
    caller.later(minutes=5)
    caller.use("admin1")
    current = await detail(client, INTAKE, number)
    row.status = ConnectorVersionStatus.VALIDATED
    row.deployed_by, row.deployed_at, row.justification = None, None, None
    await session.flush()
    redeployed = await client.post(
        f"{nb(INTAKE)}/versions/{number}/deploy-test",
        json={
            "commitSha": current["commitSha"],
            "notebookSha256": current["notebookSha256"],
            "justification": "Redeployed after a TEST tenant reset, bank change CHG-60016.",
        },
    )
    assert redeployed.status_code == 200, redeployed.text
    await pass_scenarios(session, INTAKE, number, caller.now)
    await pass_tests(session, INTAKE, number, caller.now)
    caller.use("admin2")
    stale = await promote(client, INTAKE, number, [])
    assert (stale.status_code, _reason(stale)) == (409, "shadow_waiver_stale")
    caller.use("admin3")
    fresh = await _request(client, number)
    assert fresh.status_code == 201, fresh.text


async def test_no_waiver_of_a_flow_kind_or_without_promotion_in_test(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    [silver] = registered(await sync(client), "silver-defender-xdr")
    listed = await client.get(f"{nb('silver-defender-xdr')}/versions/{silver}/shadow-waivers")
    assert listed.status_code == 200, listed.text
    assert listed.json()["eligibility"]["refusal"] == "waiver_not_applicable"
    caller.use("admin3")
    refused = await client.post(
        f"{nb('silver-defender-xdr')}/versions/{silver}/shadow-waivers",
        json={
            "reason": REASON,
            "prodVersion": 1,
            "prodEndpointSha256": "0" * 64,
            "candidateEndpointSha256": "1" * 64,
        },
    )
    assert (refused.status_code, _reason(refused)) == (409, "waiver_not_applicable")
    caller.use("lmeier")
    assert (await client.get(_waivers(1))).status_code == 403


async def test_the_instances_default_to_the_environment_without_a_connectors_version(
    session: AsyncSession,
) -> None:
    assert await waivers.instances(session, "defender-xdr") == (
        waivers.ENV_INSTANCE,
        waivers.ENV_INSTANCE,
    )
