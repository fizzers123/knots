"""``syncNotebooks``: commits of ``capabilities/`` become versions; what the sync refuses
never does (NB-015 acceptance criteria: prefix and kind, a second home, an undeclared
output, a Gold output outside the contract, a request conflict)."""

from pathlib import Path

import httpx
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_db import models as db

from .conftest import Caller, Repo, outbox_count, outbox_since, records_and_notes
from .content import (
    ALERTS_V2,
    DET,
    GOLD,
    HEALTH,
    INTAKE,
    ISOLATE,
    REQUESTS,
    SILVER,
    XDR_SOURCE,
    act,
    gold,
    intake,
    notebook,
    notebook_test,
    requests,
    silver,
)
from .helpers import nb, refusals, registered, sync


async def test_every_notebook_of_the_folder_becomes_its_first_version(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    before = await outbox_count(session)
    answer = await sync(client)
    assert answer["refused"] == []
    for stem in (INTAKE, REQUESTS, ISOLATE, SILVER, GOLD):
        assert registered(answer, stem) == [1], stem
    found = (await client.get(nb(INTAKE))).json()
    assert found["kind"] == "bronze_intake"
    assert found["sourceId"] == "defender-xdr"
    assert [v["status"] for v in found["versions"]] == ["validated"]
    silver = (await client.get(nb(SILVER))).json()
    assert [v["status"] for v in silver["versions"]] == ["draft"]
    runs = await session.scalar(
        select(func.count())
        .select_from(db.ConnectorTestRun)
        .where(db.ConnectorTestRun.status == ConnectorRunStatus.RUNNING)
    )
    assert runs == 3
    events = await outbox_since(session, before)
    assert [e for e, _, _ in await records_and_notes(session, events)] == [
        "notebook.versions_synced"
    ]
    assert (await records_and_notes(session, events))[0][1:] == (0, 1)
    again = await sync(client)
    assert again["registered"] == []


async def _refused_after(
    client: httpx.AsyncClient, repo: Repo, files: dict[str, bytes]
) -> set[tuple[str, str]]:
    await sync(client)
    repo.write_all(files)
    repo.commit("a change the sync refuses")
    answer = await sync(client)
    return refusals(answer)


async def test_the_file_prefix_and_the_kind_agree(client: httpx.AsyncClient, repo: Repo) -> None:
    meta = gold()
    found = await _refused_after(client, repo, {f"{DET}/{file_of(SILVER)}": notebook(meta)})
    assert (f"{DET}/{file_of(SILVER)}", "kind_mismatch") in found


async def test_a_source_has_one_home(client: httpx.AsyncClient, repo: Repo) -> None:
    other = (
        "schemaVersion: 1\ncapability: identity\ndatasets: [identities]\nsources:\n"
        + XDR_SOURCE.replace("capabilities: [detection]", "capabilities: [identity]")
    )
    files = {
        "capabilities/identity/capability.yaml": other.encode(),
        f"{DET}/{file_of(INTAKE)}": notebook(intake(), "import knots\n\n# changed\n"),
    }
    found = await _refused_after(client, repo, files)
    assert (f"{DET}/{file_of(INTAKE)}", "source_homed_twice") in found
    assert ("capabilities/identity/capability.yaml", "source_homed_twice") in found
    assert (f"{DET}/capability.yaml", "source_homed_twice") in found


async def test_an_output_outside_the_declaration_is_refused(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    code = "import knots\n\nknots.emit('silver.other', {})\n"
    found = await _refused_after(
        client, repo, {f"{DET}/{file_of(SILVER)}": notebook(silver(), code)}
    )
    assert (f"{DET}/{file_of(SILVER)}", "output_undeclared") in found


async def test_a_gold_output_outside_the_contract_is_refused(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    meta = gold()
    meta["outputs"] = ["gold.detection.not_in_the_contract"]
    found = await _refused_after(client, repo, {f"{DET}/{file_of(GOLD)}": notebook(meta)})
    assert (f"{DET}/{file_of(GOLD)}", "gold_output_outside_contract") in found


async def test_two_declarations_of_one_request_conflict(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    meta = act()
    requests_ = meta["requests"]
    assert isinstance(requests_, dict)
    changed = dict(HEALTH)
    changed["path"] = "/healthz"
    requests_["health"] = changed
    meta["requests"] = requests_
    other = requests()
    found = await _refused_after(
        client,
        repo,
        {
            f"{DET}/{file_of(ISOLATE)}": notebook(meta),
            f"{DET}/{file_of(REQUESTS)}": notebook(other),
        },
    )
    assert (f"{DET}/{file_of(ISOLATE)}", "request_conflict") in found


async def test_a_write_in_a_bronze_notebook_is_refused(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    meta = intake()
    requests_ = meta["requests"]
    assert isinstance(requests_, dict)
    alerts = dict(ALERTS_V2)
    alerts["effect"] = "write"
    requests_["alerts_v2"] = alerts
    found = await _refused_after(client, repo, {f"{DET}/{file_of(INTAKE)}": notebook(meta)})
    assert (f"{DET}/{file_of(INTAKE)}", "write_in_read_mode") in found


async def test_a_request_name_that_is_no_literal_is_refused(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    code = "import knots\n\nname = 'alerts_v2'\nknots.fetch(name)\n"
    found = await _refused_after(
        client, repo, {f"{DET}/{file_of(INTAKE)}": notebook(intake(), code)}
    )
    assert (f"{DET}/{file_of(INTAKE)}", "request_name_not_literal") in found


async def test_the_folder_rules(client: httpx.AsyncClient, repo: Repo) -> None:
    """A file outside ND14's rules refuses the folder: nothing of it is registered."""
    await sync(client)
    repo.write(f"{DET}/notes.txt", b"not allowed\n")
    repo.write(f"{DET}/{file_of(GOLD)}", notebook(gold(), "import knots\n\n# changed\n"))
    repo.commit("a stray file")
    answer = await sync(client)
    assert {r for _, r in refusals(answer)} == {"folder_rules"}
    assert answer["registered"] == []


async def test_a_missing_test_is_refused(client: httpx.AsyncClient, repo: Repo) -> None:
    await sync(client)
    repo.remove(notebook_test(DET, GOLD))
    repo.write(f"{DET}/{file_of(GOLD)}", notebook(gold(), "import knots\n\n# changed\n"))
    repo.commit("gold without its test")
    answer = await sync(client)
    assert (notebook_test(DET, GOLD), "folder_rules") in refusals(answer)
    assert registered(answer, GOLD) == []


async def test_commits_of_unmapped_authors_are_skipped(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    """A later commit by a platform admin names the unknown author as a contributor
    (``?``)."""
    await sync(client)
    repo.write(f"{DET}/{file_of(GOLD)}", notebook(gold(), "import knots\n\n# outside\n"))
    repo.commit("from outside", email="someone@outside.example")
    answer = await sync(client)
    assert registered(answer, GOLD) == []
    repo.write(f"{DET}/{file_of(GOLD)}", notebook(gold(), "import knots\n\n# admin\n"))
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(intake(), "import knots\n\n# admin\n"))
    repo.commit("by admin1")
    answer = await sync(client)
    assert registered(answer, GOLD) == [2]
    flow = await session.scalar(
        select(db.FlowVersion).where(
            db.FlowVersion.flow_id == "detection--gold", db.FlowVersion.version == 2
        )
    )
    assert flow is not None
    assert "?" in flow.contributor_ids
    [number] = registered(answer, INTAKE)
    found = (await client.get(nb(INTAKE))).json()
    assert found["versions"][-1]["status"] == "invalid"
    checks = await session.scalars(
        select(db.ConnectorCheck.failures)
        .join(db.ConnectorVersion, db.ConnectorVersion.id == db.ConnectorCheck.version_id)
        .where(
            db.ConnectorVersion.connector_id == f"detection--{INTAKE}",
            db.ConnectorVersion.version == number,
        )
    )
    assert any(f[0]["reason"] == "unmapped_author" for f in checks)


async def test_a_release_commit_is_a_proposed_upgrade(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    """A flow kind has no release proposal."""
    await sync(client)
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(intake(), "import knots\n\n# release\n"))
    repo.write(f"{DET}/{file_of(GOLD)}", notebook(gold(), "import knots\n\n# release\n"))
    repo.commit("knots release", email="knots@privatbank.example")
    before = await outbox_count(session)
    answer = await sync(client)
    assert registered(answer, INTAKE) == [2]
    assert registered(answer, GOLD) == []
    found = (await client.get(nb(INTAKE))).json()
    assert found["versions"][-1]["origin"] == "upgrade"
    [event] = await outbox_since(session, before)
    assert event.payload["upgradeProposed"] == [{"notebookId": f"detection/{INTAKE}", "version": 2}]


async def test_who_may_sync(client: httpx.AsyncClient, caller: Caller) -> None:
    for who in ("pfrei", "aweber", "lmeier", "sbrunner"):
        caller.use(who)
        response = await client.post("/notebooks/sync")
        assert response.status_code == 403, who


async def test_an_unreadable_repository_is_503(
    app: FastAPI, client: httpx.AsyncClient, tmp_path: Path
) -> None:
    app.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=tmp_path / "missing"
    )
    response = await client.post("/notebooks/sync")
    assert response.status_code == 503
