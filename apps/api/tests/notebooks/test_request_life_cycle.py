"""The life cycle of the notebooks that declare requests (Bronze intake, Bronze requests,
Act) reproduces the connector life cycle's refusals with the same codes
(``apps/api/tests/connector_content/``): deploy, owner approval, the gate, promotion,
degraded, rollback."""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.connector_content import ConnectorCheckKind, ConnectorVersionStatus
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, Caller, Repo
from .content import (
    ALERTS_V2,
    DET,
    INTAKE,
    ISOLATE,
    REQUESTS,
    XDR_SOURCE,
    intake,
    manifest_text,
    notebook,
    notebook_test,
)
from .helpers import (
    approve_owner,
    complete_shadow,
    connector_row,
    deploy,
    detail,
    nb,
    pass_scenarios,
    pass_tests,
    promote,
    promote_body,
    registered,
    sync,
    to_prod,
    to_test,
)


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


def _intake_change(repo: Repo, top: str = "{{ page.size }}") -> str:
    meta = intake()
    alerts = dict(ALERTS_V2)
    alerts["query"] = {"since": "{{ cursor.since | iso8601 }}", "top": top, "$filter": "x eq 1"}
    requests = meta["requests"]
    assert isinstance(requests, dict)
    requests["alerts_v2"] = alerts
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(meta))
    return repo.commit("narrower intake")


async def test_deploy_refuses_like_the_connector_deploy(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    [number] = registered(await sync(client), INTAKE)
    before_the_test_passed = await deploy(client, INTAKE, number)
    assert (before_the_test_passed.status_code, _reason(before_the_test_passed)) == (
        409,
        "test_insufficient",
    )
    await pass_tests(session, INTAKE, number, caller.now)
    wrong = await deploy(client, INTAKE, number, notebookSha256="0" * 64)
    assert (wrong.status_code, _reason(wrong)) == (409, "hash_mismatch")
    missing = await deploy(client, INTAKE, number, justification=None)
    assert missing.status_code == 422
    short = await deploy(client, INTAKE, number, justification="too short")
    assert short.status_code == 422
    caller.use("pfrei")
    assert (await deploy(client, INTAKE, number)).status_code == 403
    caller.use("admin1")
    ok = await deploy(client, INTAKE, number)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "in_test"
    assert ok.json()["justification"] == JUSTIFICATION
    again = await deploy(client, INTAKE, number)
    assert (again.status_code, _reason(again)) == (409, "not_validated")


async def test_an_invalid_version_is_never_deployed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await sync(client)
    meta = intake()
    requests = meta["requests"]
    assert isinstance(requests, dict)
    alerts = dict(ALERTS_V2)
    alerts["headers"] = {"Authorization": "Bearer {{ instance.tenant }}"}
    requests["alerts_v2"] = alerts
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(meta))
    repo.commit("an authorization header")
    answer = await sync(client)
    assert registered(answer, INTAKE) == [2]
    found = (await client.get(nb(INTAKE))).json()
    assert found["versions"][-1]["status"] == "invalid"
    row = await connector_row(session, INTAKE, 2)
    assert row.status is ConnectorVersionStatus.INVALID
    response = await deploy(client, INTAKE, 2)
    assert (response.status_code, _reason(response)) == (409, "not_validated")


async def test_owner_approval_refusals(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    await sync(client)
    current = await detail(client, ISOLATE, 2)
    caller.use("sbrunner")
    early = await approve_owner(client, ISOLATE, 2, current)
    assert (early.status_code, _reason(early)) == (409, "not_in_test")
    await to_test(client, session, caller, ISOLATE, number=2)
    current = await detail(client, ISOLATE, 2)
    caller.use("approver2")
    outside = await approve_owner(client, ISOLATE, 2, current)
    assert (outside.status_code, _reason(outside)) == (403, "owner_not_in_team")
    caller.use("admin2")
    admin = await approve_owner(client, ISOLATE, 2, current)
    assert (admin.status_code, _reason(admin)) == (403, "no_rule")
    caller.use("sbrunner")
    stale = await approve_owner(client, ISOLATE, 2, current, notebookSha256="0" * 64)
    assert (stale.status_code, _reason(stale)) == (409, "hash_mismatch")
    code = await approve_owner(client, ISOLATE, 2, current, codeSha256="0" * 64)
    assert (code.status_code, _reason(code)) == (409, "hash_mismatch")
    ok = await approve_owner(client, ISOLATE, 2, current)
    assert ok.status_code == 200, ok.text
    assert ok.json()["subjectType"] == "connector_version"
    twice = await approve_owner(client, ISOLATE, 2, current)
    assert (twice.status_code, _reason(twice)) == (409, "already_approved")


async def test_a_bronze_read_needs_no_owner(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    number = await to_test(client, session, caller, INTAKE)
    current = await detail(client, INTAKE, number)
    caller.use("sbrunner")
    response = await approve_owner(client, INTAKE, number, current)
    assert (response.status_code, _reason(response)) == (409, "owner_approval_not_required")


async def test_the_owner_who_contributed_cannot_approve(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    await sync(client)
    repo.write(f"{DET}/tests/test_act_defender_endpoint_endpoint_isolate.py", b"# changed\n")
    repo.commit("a test change by the owner", email="sbrunner@privatbank.example")
    [number] = registered(await sync(client), ISOLATE)
    await to_test(client, session, caller, ISOLATE, number=number)
    current = await detail(client, ISOLATE, number)
    caller.use("sbrunner")
    response = await approve_owner(client, ISOLATE, number, current)
    assert (response.status_code, _reason(response)) == (403, "owner_conflict")


async def test_without_a_version_in_prod_nothing_is_deployed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """A fresh database: the shipped notebooks reach PROD through the baseline; another
    first version would be a new connector (``no_prod_version``, as CN-020)."""
    [number] = registered(await sync(client), INTAKE)
    await pass_tests(session, INTAKE, number, caller.now)
    response = await deploy(client, INTAKE, number)
    assert (response.status_code, _reason(response)) == (409, "no_prod_version")


async def test_promotion_refusals(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    """The author and deployer (admin1) never promotes, and every change of an Act notebook
    needs the owner (ADR 0021 section 6)."""
    number = await to_test(client, session, caller, ISOLATE)
    current = await detail(client, ISOLATE, number)
    shadow = await complete_shadow(session, ISOLATE, number, caller.now)
    own = await promote(client, ISOLATE, number, shadow)
    assert own.status_code == 403
    assert _reason(own) in {"own_commit", "own_deployment"}
    caller.use("pfrei")
    lead = await promote(client, ISOLATE, number, shadow)
    assert (lead.status_code, _reason(lead)) == (403, "no_rule")
    caller.use("admin2")
    missing = await promote(client, ISOLATE, number, shadow)
    assert (missing.status_code, _reason(missing)) == (409, "owner_approval_missing")
    gate = missing.json()["details"]["gate"]
    assert gate["ownerApprovalRequired"] is True
    caller.use("sbrunner")
    assert (await approve_owner(client, ISOLATE, number, current)).status_code == 200
    caller.use("admin2")
    wrong = await client.post(
        f"{nb(ISOLATE)}/versions/{number}/promote-prod",
        json=promote_body(current, shadow, testSha256="0" * 64),
    )
    assert (wrong.status_code, _reason(wrong)) == (409, "hash_mismatch")
    requests = await client.post(
        f"{nb(ISOLATE)}/versions/{number}/promote-prod",
        json=promote_body(current, shadow, requestsSha256="0" * 64),
    )
    assert (requests.status_code, _reason(requests)) == (409, "hash_mismatch")
    preview = (await client.get(f"{nb(ISOLATE)}/versions/{number}/promotion-gate")).json()
    assert preview["allowed"] is True
    assert preview["checks"][0]["name"] == "unit_test"
    ok = await promote(client, ISOLATE, number, shadow)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "in_prod"
    found = (await client.get(nb(ISOLATE))).json()
    assert (found["prodVersion"], found["enabled"], found["actionId"]) == (
        number,
        True,
        "endpoint.isolate",
    )


async def test_a_failing_scenario_or_test_refuses_the_promotion(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    [number] = registered(await sync(client), INTAKE)
    await pass_tests(session, INTAKE, number, caller.now)
    assert (await deploy(client, INTAKE, number)).status_code == 200
    await pass_scenarios(session, INTAKE, number, caller.now, failing=True)
    await pass_tests(session, INTAKE, number, caller.now)
    caller.use("admin2")
    response = await promote(client, INTAKE, number, [])
    assert (response.status_code, _reason(response)) == (409, "scenarios_failed")


async def test_the_intake_is_shadowed_against_its_connector_definition(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    legacy: list[str],
) -> None:
    """ND13: the generated notebook is the next version of its source's definition (after
    defender-xdr v1), and its read shadow runs against what PROD runs today."""
    assert "defender-xdr" in legacy
    [number] = registered(await sync(client), INTAKE)
    assert number == 2
    number = await to_test(client, session, caller, INTAKE, number=number)
    found = (await client.get(nb(INTAKE))).json()
    assert found["legacyConnectorId"] == "defender-xdr"
    caller.use("admin2")
    early = await promote(client, INTAKE, number, [])
    assert (early.status_code, _reason(early)) == (409, "shadow_insufficient")
    shadow = await complete_shadow(session, INTAKE, number, caller.now, polls=3, missing=2)
    unreviewed = await promote(client, INTAKE, number, [])
    assert (unreviewed.status_code, _reason(unreviewed)) == (409, "shadow_not_reviewed")
    unconfirmed = await promote(client, INTAKE, number, shadow)
    assert (unconfirmed.status_code, _reason(unconfirmed)) == (409, "shadow_missing_unconfirmed")
    ok = await promote(client, INTAKE, number, shadow, missingConfirmed=True)
    assert ok.status_code == 200, ok.text


async def test_the_promoter_may_not_have_contributed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    """Two commits register one version each; the promoter changed the second."""
    await sync(client)
    _intake_change(repo)
    repo.write(f"{DET}/tests/test_bronze_defender_xdr.py", b"# admin2\n")
    repo.commit("admin2 changes the test", email="admin2@privatbank.example")
    first, number = registered(await sync(client), INTAKE)
    assert number == first + 1
    number = await to_test(client, session, caller, INTAKE, number=number, deployer="admin3")
    caller.use("admin2")
    response = await promote(client, INTAKE, number, [])
    assert response.status_code == 403
    assert _reason(response) in {"own_commit", "own_contribution"}


@pytest.fixture
async def two_in_prod(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> tuple[int, int]:
    first = await to_prod(client, session, caller, INTAKE)
    _intake_change(repo)
    caller.use("admin1")
    [second] = registered(await sync(client), INTAKE)
    number = await to_test(client, session, caller, INTAKE, number=second)
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    caller.use("admin2")
    response = await promote(client, INTAKE, number, shadow)
    assert response.status_code == 200, response.text
    return first, second


async def test_degraded_and_the_bounded_rollback(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    two_in_prod: tuple[int, int],
) -> None:
    first, second = two_in_prod
    body = {"fromVersion": second, "toVersion": first, "justification": JUSTIFICATION}
    caller.use("admin3")
    early = await client.post(f"{nb(INTAKE)}/rollback", json=body)
    assert (early.status_code, _reason(early)) == (409, "not_degraded")
    caller.use("pfrei")
    old = await client.post(
        f"{nb(INTAKE)}/versions/{first}/mark-degraded", json={"reason": "canary failed"}
    )
    assert (old.status_code, _reason(old)) == (409, "not_in_prod")
    marked = await client.post(
        f"{nb(INTAKE)}/versions/{second}/mark-degraded", json={"reason": "canary failed"}
    )
    assert marked.status_code == 200, marked.text
    assert marked.json()["status"] == "degraded"
    twice = await client.post(
        f"{nb(INTAKE)}/versions/{second}/mark-degraded", json={"reason": "again"}
    )
    assert (twice.status_code, _reason(twice)) == (409, "already_degraded")
    caller.use("pfrei")
    lead = await client.post(f"{nb(INTAKE)}/rollback", json=body)
    assert (lead.status_code, _reason(lead)) == (403, "no_rule")
    caller.use("admin3")
    skip = await client.post(
        f"{nb(INTAKE)}/rollback",
        json={"fromVersion": second, "toVersion": first - 1, "justification": JUSTIFICATION}
        if first > 1
        else {"fromVersion": second + 1, "toVersion": first, "justification": JUSTIFICATION},
    )
    assert skip.status_code == 409
    assert _reason(skip) in {"not_immediate_predecessor", "version_mismatch"}
    ok = await client.post(f"{nb(INTAKE)}/rollback", json=body)
    assert ok.status_code == 200, ok.text
    assert ok.json()["prodVersion"] == first


async def test_no_rollback_past_a_blocked_restore(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    first = await to_prod(client, session, caller, INTAKE)
    _intake_change(repo)
    caller.use("admin1")
    [second] = registered(await sync(client), INTAKE)
    number = await to_test(client, session, caller, INTAKE, number=second)
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    caller.use("admin2")
    blocked = await promote(client, INTAKE, number, shadow, restorePrevious="blocked")
    assert blocked.status_code == 200, blocked.text
    caller.use("pfrei")
    await client.post(f"{nb(INTAKE)}/versions/{second}/mark-degraded", json={"reason": "x"})
    caller.use("admin3")
    response = await client.post(
        f"{nb(INTAKE)}/rollback",
        json={"fromVersion": second, "toVersion": first, "justification": JUSTIFICATION},
    )
    assert (response.status_code, _reason(response)) == (409, "restore_blocked")


async def test_a_first_version_has_nothing_to_roll_back_to(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    number = await to_prod(client, session, caller, INTAKE)
    caller.use("pfrei")
    await client.post(f"{nb(INTAKE)}/versions/{number}/mark-degraded", json={"reason": "x"})
    caller.use("admin3")
    response = await client.post(
        f"{nb(INTAKE)}/rollback",
        json={"fromVersion": number + 1, "toVersion": number, "justification": JUSTIFICATION},
    )
    assert response.status_code == 409
    assert _reason(response) in {"no_previous_version", "version_mismatch"}


async def test_unknown_notebooks_and_versions_are_404(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await sync(client)
    assert (await client.get(nb("bronze-unknown"))).status_code == 404
    assert (await client.get(f"{nb(INTAKE)}/versions/9")).status_code == 404
    assert (await client.get(nb(REQUESTS, "ueba"))).status_code == 404
    caller.use("lmeier")
    assert (await client.get(nb(INTAKE))).status_code == 403


async def test_a_failed_replay_refuses_the_promotion(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    number = await to_test(client, session, caller, INTAKE)
    row = await connector_row(session, INTAKE, number)
    session.add(
        db.ConnectorCheck(
            version_id=row.id,
            kind=ConnectorCheckKind.REPLAY,
            passed=False,
            compiled_sha256=row.compiled_sha256,
            failures=[{"testId": "replay:alerts_v2", "reason": "mismatch"}],
            failure_count=1,
            checked_at=caller.now + timedelta(minutes=5),
        )
    )
    await session.flush()
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    caller.use("admin2")
    response = await promote(client, INTAKE, number, shadow)
    assert (response.status_code, _reason(response)) == (409, "replay_failed")


async def test_a_non_get_read_needs_its_purity_proof(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    [number] = registered(await sync(client), REQUESTS)
    await pass_tests(session, REQUESTS, number, caller.now)
    assert (await deploy(client, REQUESTS, number)).status_code == 200
    await pass_tests(session, REQUESTS, number, caller.now)
    caller.use("admin2")
    response = await promote(client, REQUESTS, number, [])
    assert (response.status_code, _reason(response)) == (409, "purity_missing")
    gate = response.json()["details"]["gate"]
    purity = next(c for c in gate["checks"] if c["name"] == "read_purity")
    assert purity["requestNames"] == ["query"]


async def test_a_product_the_mock_world_does_not_model_has_no_test_stage(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, legacy: list[str]
) -> None:
    source = XDR_SOURCE.replace("defender-xdr:", "acme-edr:").replace(
        "Microsoft Defender XDR", "Acme EDR"
    )
    repo.write(
        f"{DET}/capability.yaml", manifest_text().replace(XDR_SOURCE, XDR_SOURCE + source).encode()
    )
    meta = intake()
    meta["source"] = "acme-edr"
    meta["outputs"] = ["bronze.acme-edr"]
    repo.write(f"{DET}/bronze/bronze-acme-edr.ipynb", notebook(meta))
    repo.write(notebook_test(DET, "bronze-acme-edr"), b"# test\n")
    repo.commit("a product without a TEST stage")
    answer = await sync(client)
    [number] = registered(answer, "bronze-acme-edr")
    await pass_tests(session, "bronze-acme-edr", number, caller.now)
    response = await deploy(client, "bronze-acme-edr", number)
    assert (response.status_code, _reason(response)) == (409, "not_promotable")


async def test_an_invalid_version_names_the_guardrail(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    await sync(client)
    meta = intake()
    requests_ = meta["requests"]
    assert isinstance(requests_, dict)
    alerts = dict(ALERTS_V2)
    alerts["headers"] = {"Authorization": "Bearer {{ instance.tenant }}"}
    requests_["alerts_v2"] = alerts
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(meta))
    repo.commit("an authorization header")
    [number] = registered(await sync(client), INTAKE)
    row = await connector_row(session, INTAKE, number)
    failures = [
        f
        for c in await session.scalars(
            select(db.ConnectorCheck).where(db.ConnectorCheck.version_id == row.id)
        )
        for f in c.failures
    ]
    assert any(
        f["reason"] == "header_not_allowed"
        and str(f["path"]).startswith("metadata.knots.requests.alerts_v2")
        for f in failures
    ), failures


async def test_a_requests_notebook_needs_its_request_shadow(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    """The request shadow (new, section 5): a sample of PROD's queries answered by the
    candidate too, at least 3 reviewed calls, against the source's PROD definition."""
    number = await to_test(client, session, caller, REQUESTS)
    caller.use("admin2")
    early = await promote(client, REQUESTS, number, [])
    assert (early.status_code, _reason(early)) == (409, "shadow_insufficient")
    shadow = await complete_shadow(session, REQUESTS, number, caller.now, missing=1)
    unconfirmed = await promote(client, REQUESTS, number, shadow)
    assert (unconfirmed.status_code, _reason(unconfirmed)) == (409, "shadow_missing_unconfirmed")
    ok = await promote(client, REQUESTS, number, shadow, missingConfirmed=True)
    assert ok.status_code == 200, ok.text
