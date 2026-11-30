"""Sync and validation (CN-020): the baseline as version 1, commits as versions, validated
or invalid with paths, the replay tests queued to the worker."""

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db import models as db

from .conftest import SHIPPED, Caller, Repo, outbox_count, outbox_since
from .helpers import (
    MDE,
    READ_AFTER,
    READ_BEFORE,
    XDR,
    complete_shadow,
    promote,
    row,
    sync,
    to_test,
    version,
)


async def test_the_baseline_is_version_one_of_every_definition_in_prod(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Platform admins see each definition's instance host."""
    response = await client.get("/connectors/definitions")
    assert response.status_code == 200, response.text
    found = {d["connectorId"]: d for d in response.json()}
    assert set(found) == {"defender-xdr", "defender-endpoint", "defender-office"}
    for definition in found.values():
        assert definition["prod"]["version"] == 1
        assert definition["prod"]["status"] == "in_prod"
        assert definition["instanceHost"]
    assert found[XDR]["role"] == "source"
    assert found["defender-office"]["role"] == "both"
    caller.use("pfrei")
    lead = (await client.get("/connectors/definitions")).json()
    assert all(d["instanceHost"] is None for d in lead)
    for who in ("lmeier", "approver2", "sbrunner"):
        caller.use(who)
        assert (await client.get("/connectors/definitions")).status_code == 403, who


async def test_the_unchanged_baseline_commit_is_no_new_version(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    assert await sync(client) == []
    [event] = await outbox_since(session, before)
    assert event.event_type == "connector.versions_synced"
    assert event.payload["registered"] == []


async def test_a_read_change_is_validated_and_its_tests_are_queued(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    """The contributors leave out the baseline import before the change. The version's
    documents are the committed files: the definition and the shipped scenarios and
    fixtures (CN-024)."""
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    repo.commit("xdr: keep the annotation in the payload")
    [registered] = await sync(client)
    assert registered == {
        "connectorId": XDR,
        "version": 2,
        "commitSha": registered["commitSha"],
        "status": "validated",
    }
    current = await version(client, XDR, 2)
    assert current["readsChanged"] is True
    assert current["actionsChanged"] is False
    assert current["ownerApprovalRequired"] is False
    assert current["authorId"] == "admin1"
    assert current["contributorIds"] == ["admin1"]
    runs = (await client.get(f"/connectors/{XDR}/versions/2/test-runs")).json()
    assert [r["status"] for r in runs] == ["running"]
    assert runs[0]["compiledSha256"] == current["compiledSha256"]
    job = await session.scalar(
        text("SELECT task_name FROM procrastinate_jobs WHERE queueing_lock LIKE :l"),
        {"l": f"vibesoar.connectors.run_tests:{runs[0]['id']}"},
    )
    assert job == "vibesoar.connectors.run_tests"
    detail = (await client.get(f"/connectors/{XDR}/versions/2")).json()
    assert [c["kind"] for c in detail["checks"]] == ["schema", "compile", "kinds", "guardrails"]
    assert all(c["passed"] for c in detail["checks"])
    shipped = sorted(
        p.relative_to(SHIPPED).as_posix() for p in (SHIPPED / XDR).rglob("*") if p.is_file()
    )
    assert f"{XDR}/connector.yaml" in shipped
    assert [d["path"] for d in detail["documents"]] == [f"connectors/{p}" for p in shipped]
    assert detail["summary"]["role"] == "source"


async def test_a_definition_that_breaks_a_guardrail_is_invalid_with_its_path(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    """An invalid version is never deployed."""
    repo.edit(
        XDR,
        'X-Mock-World-Tenant: "{{ instance.tenant }}"',
        'X-Mock-World-Tenant: "{{ instance.tenant }}"\n  Authorization: "Bearer x"',
    )
    repo.commit("xdr: a header of its own")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = (await client.get(f"/connectors/{XDR}/versions/2")).json()
    assert detail["version"]["compiledSha256"] is None
    failures = [f for c in detail["checks"] for f in c["failures"]]
    assert {
        "path": "headers.Authorization",
        "reason": "header_not_allowed",
        "guardrail": "CG4",
    } in [{k: f.get(k) for k in ("path", "reason", "guardrail")} for f in failures]
    response = await client.post(
        f"/connectors/{XDR}/versions/2/deploy-test",
        json={
            "commitSha": detail["version"]["commitSha"],
            "contentSha256": detail["version"]["contentSha256"],
            "justification": "Defender connector change for the sync test.",
        },
    )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_validated"


async def test_a_file_outside_the_layout_is_refused(client: httpx.AsyncClient, repo: Repo) -> None:
    repo.write(f"connectors/{XDR}/notes.txt", b"not content\n")
    repo.commit("xdr: notes")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = (await client.get(f"/connectors/{XDR}/versions/2")).json()
    [schema] = detail["checks"]
    assert schema["kind"] == "schema"
    assert schema["failures"][0]["reason"] == "file_not_allowed"


async def test_commits_of_unmapped_authors_are_skipped_and_taint_later_versions(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    repo.commit("xdr: by someone outside the bank", email="mallory@elsewhere.example")
    assert await sync(client) == []
    repo.edit(XDR, "limits: { pageSize: 500", "limits: { pageSize: 400")
    repo.commit("xdr: smaller pages")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = (await client.get(f"/connectors/{XDR}/versions/{registered['version']}")).json()
    [failure] = detail["checks"][0]["failures"]
    assert (failure["path"], failure["reason"]) == ("commit.author", "unmapped_author")
    assert (await row(session, XDR, 2)).author_id == "admin1"


async def test_a_code_connector_folder_never_becomes_a_version(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    repo.write("connectors/cyberark/connector.yaml", b"schemaVersion: 1\nid: cyberark\n")
    repo.commit("cyberark as content")
    before = await outbox_count(session)
    assert await sync(client) == []
    [event] = await outbox_since(session, before)
    assert event.payload["codeConnectorsRefused"] == ["cyberark"]
    found = await session.scalar(
        select(db.ConnectorVersion).where(db.ConnectorVersion.connector_id == "cyberark")
    )
    assert found is None


async def test_only_platform_admins_sync(client: httpx.AsyncClient, caller: Caller) -> None:
    for who in ("pfrei", "aweber", "sbrunner", "lmeier"):
        caller.use(who)
        response = await client.post("/connectors/definitions/sync")
        assert response.status_code == 403, who
        assert response.json()["details"]["reason"] == "no_rule"


async def test_versions_are_listed_newest_first(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    repo.edit(
        MDE, "endpoint.block_ioc: { request: action }", "endpoint.block_ioc: { request: action }"
    )
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    repo.commit("xdr: read change")
    await sync(client)
    page = (await client.get(f"/connectors/{XDR}/versions", params={"limit": 1})).json()
    assert [v["version"] for v in page["items"]] == [2]
    more = (
        await client.get(
            f"/connectors/{XDR}/versions", params={"limit": 1, "cursor": page["nextCursor"]}
        )
    ).json()
    assert [v["version"] for v in more["items"]] == [1]
    assert more["items"][0]["origin"] == "baseline"
    caller.use("aweber")
    assert (await client.get(f"/connectors/{XDR}/versions")).status_code == 200


SCENARIO = b"""why: An alert of the TEST tenant arrives as one event
steps:
  - fetch: events
expect:
  - count: 1
"""


async def test_an_author_scenario_runs_in_test_and_removing_it_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """One run per scenario: this one and the shipped ones (CN-024)."""
    repo.write(f"connectors/{XDR}/scenarios/alert-arrives.yaml", SCENARIO)
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, session, caller, repo, XDR)
    runs = (await client.get(f"/connectors/{XDR}/versions/{number}/scenario-runs")).json()
    assert {r["check"] for r in runs} == {"error_mapping", "author_scenario"}
    [author] = [r for r in runs if r["scenarioId"] == "alert-arrives"]
    assert author["check"] == "author_scenario"
    shadow = await complete_shadow(session, XDR, number, caller.now)
    caller.use("admin2")
    assert (await promote(client, XDR, number, shadow)).status_code == 200

    repo.remove(f"connectors/{XDR}/scenarios/alert-arrives.yaml")
    repo.commit("xdr: drop the scenario")
    caller.use("admin1")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = (await client.get(f"/connectors/{XDR}/versions/{registered['version']}")).json()
    [failure] = detail["checks"][0]["failures"]
    assert failure["reason"] == "scenario_removed"
    assert failure["path"] == "files.scenarios.alert-arrives.yaml"
