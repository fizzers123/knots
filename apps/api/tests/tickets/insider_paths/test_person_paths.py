"""AN-023 (ADR 0029 IR4): one test per path from a person to a case. For each, a reader with
every other right (``omni``: every role, every team with the topic ``insider``, ``hr``,
``cid``, the case's active reveal) and the other readers find no link from
``user:u10227`` to the case, while the same path does find the trigger incident (the
control: the case is left out by the rule, not by chance)."""

import json

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.insider_note import TEXT
from vibesoar_db.models import Notification, Provenance
from vibesoar_db.rls import system_writes

from .conftest import (
    CASE_READERS,
    DEVICE,
    DLP,
    READERS,
    SUBJECT,
    SUBJECT_ALIASES,
    Caller,
    no_case_in,
    open_revealed,
    system,
    use,
    world,
)

RISK = "/ueba/users/u10227/risk"


async def test_the_risk_page_links_no_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """``ueba_risk``'s linked work items: the case's signal and note name the subject, and
    still the case is not listed; the trigger, whose signal names them too, is."""
    with world():
        opened = await open_revealed(client, caller, session)
        for who in READERS:
            use(caller, who)
            risk = await client.get(RISK)
            assert risk.status_code in {200, 404}, (who, risk.text)
            assert no_case_in(risk.text, opened.case_id), who
            if who in {"omni", "pfrei"}:
                assert DLP in [t["id"] for t in risk.json()["tickets"]], who


async def test_the_graph_and_its_neighbourhoods_lead_to_no_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        opened = await open_revealed(client, caller, session)
        for who in READERS:
            use(caller, who)
            for ref in (SUBJECT, "user:u10227@privatbank.example", DEVICE):
                entity = await client.get(f"/entities/{ref}")
                assert no_case_in(entity.text, opened.case_id), (who, ref)
                for depth in (1, 2, 3):
                    around = await client.get(
                        f"/entities/{ref}/neighbourhood", params={"depth": depth}
                    )
                    assert no_case_in(around.text, opened.case_id), (who, ref, depth)


async def test_a_provenance_record_never_names_a_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Even a provenance record that points at a case (no module writes one) shows no id."""
    with world():
        opened = await open_revealed(client, caller, session)
        async with system_writes(session):
            session.add(
                Provenance(object_id=DEVICE, request_ticket_id=opened.case_id, reason="Forged")
            )
            await session.flush()
        for who in READERS:
            use(caller, who)
            answer = await client.get(f"/entities/{DEVICE}/provenance")
            assert no_case_in(answer.text, opened.case_id), who
            if answer.status_code == 200:
                assert answer.json()["requestTicketId"] is None


async def test_the_involved_filter_and_queue_never_hold_a_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Who opened, works, decided or holds a reveal of the case is not "involved" in it for
    any list: not even a mention notification on the case (no module writes one) puts it in
    a list."""
    with world():
        opened = await open_revealed(client, caller, session)
        async with system_writes(session):
            session.add_all(
                Notification(user_id=u, kind="mention", ticket_id=opened.case_id)
                for u in ("omni", "pfrei", "aweber", "rkeller")
            )
            await session.flush()
        for who in READERS:
            use(caller, who)
            for status in ("open", "all"):
                mine = await client.get("/tickets", params={"involved": "me", "status": status})
                assert no_case_in(mine.text, opened.case_id), (who, status)
            queues = await client.get("/queues")
            for queue in queues.json() if queues.status_code == 200 else []:
                if queue["kind"] == "group":
                    continue
                path = f"/queues/{queue['id']}/tickets"
                listed = await client.get(path, params={"status": "all"})
                assert no_case_in(listed.text, opened.case_id), (who, queue["id"])


async def test_the_trigger_shows_only_the_note_and_only_to_the_case_readers(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The trigger incident's links and activity: no link, child, context or lineage names
    the case; its feed shows "Linked to an insider risk case." (no id, no subject, no actor)
    to the case's readers only, and nothing to anyone else."""
    with world():
        opened = await open_revealed(client, caller, session)
        shown: dict[str, bool] = {}
        for who in READERS:
            use(caller, who)
            for path in ("", "/children", "/context", "/lineage", "/signals"):
                answer = await client.get(f"/tickets/{DLP}{path}")
                assert no_case_in(answer.text, opened.case_id), (who, path)
            feed = await client.get(f"/tickets/{DLP}/activity", params={"limit": 200})
            assert no_case_in(feed.text, opened.case_id), who
            if feed.status_code != 200:
                continue
            notes = [e for e in feed.json()["items"] if e["textMd"] == TEXT]
            shown[who] = bool(notes)
            for note in notes:
                assert (note["kind"], note["actorId"], note["entityRef"], note["eventRef"]) == (
                    "system",
                    None,
                    None,
                    None,
                )
                assert "href" not in note["html"]
            history = await client.get(f"/tickets/{DLP}/activity", params={"filter": "history"})
            comments = await client.get(f"/tickets/{DLP}/activity", params={"filter": "comments"})
            assert (TEXT in history.text) is bool(notes), who
            assert TEXT not in comments.text, who
            total = feed.json()["total"]
            assert total == len(feed.json()["items"]), who
        assert {w for w, seen in shown.items() if seen} == {
            w for w in shown if w in CASE_READERS
        }, shown
        assert shown.get("pfrei"), shown
        assert shown.get("omni"), shown
        assert shown.get("rkeller") is not True, shown


async def test_the_note_keeps_the_feed_order_and_its_cursor(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        await open_revealed(client, caller, session)
        use(caller, "pfrei")
        whole = (await client.get(f"/tickets/{DLP}/activity", params={"limit": 200})).json()
        seen: list[str] = []
        cursor: str | None = None
        while True:
            params: dict[str, str | int] = {"limit": 1}
            if cursor is not None:
                params["cursor"] = cursor
            page = (await client.get(f"/tickets/{DLP}/activity", params=params)).json()
            seen += [e["id"] for e in page["items"]]
            cursor = page["nextCursor"]
            if cursor is None:
                break
        assert seen == [e["id"] for e in whole["items"]]
        assert TEXT in json.dumps(whole)


async def test_the_markdown_reference_renderer_never_links_a_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A case id in a comment on the trigger stays the text its author wrote: never a link,
    for any reader (its own readers included), in the feed and in the preview."""
    with world():
        opened = await open_revealed(client, caller, session)
        use(caller, "pfrei")
        text = f"Handed over to Insider Risk, see {opened.case_id} and {DLP}."
        written = await client.post(f"/tickets/{DLP}/comments", json={"textMd": text})
        assert written.status_code == 201, written.text
        for who in READERS:
            use(caller, who)
            preview = await client.post("/markdown/preview", json={"textMd": text})
            if preview.status_code == 200:
                assert f"/tickets/{opened.case_id}" not in preview.text, who
            feed = await client.get(f"/tickets/{DLP}/activity", params={"limit": 200})
            if feed.status_code == 200:
                [entry] = [e for e in feed.json()["items"] if e["id"] == written.json()["id"]]
                assert f"/tickets/{opened.case_id}" not in entry["html"], who
                assert f'href="/tickets/{DLP}"' in entry["html"], who


async def test_notifications_name_a_case_by_kind_and_id_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Notifications and digests: a notification about the case is a kind and ids, for the
    people a decision waits on (AN-022); no mention notifies about a case, and none names
    the subject."""
    with world():
        opened = await open_revealed(client, caller, session)
        use(caller, "pfrei")
        mention = f"@irt2 @rkeller @omni please read {opened.case_id}"
        written = await client.post(f"/tickets/{DLP}/comments", json={"textMd": mention})
        assert written.status_code == 201, written.text
        rows = await system(session, select(Notification))
        about_case = [n for n in rows if n.ticket_id == opened.case_id]
        assert about_case, "AN-022 notifies the deciders"
        assert {n.kind for n in about_case} <= {"insider_decision", "insider_reveal_granted"}
        for n in rows:
            stored = json.dumps(
                {"kind": n.kind, "ticket": n.ticket_id, "user": n.user_id, "actor": n.actor_id}
            )
            for alias in SUBJECT_ALIASES:
                assert alias not in stored, alias
        mentions = [n for n in rows if n.kind == "mention"]
        assert all(n.ticket_id != opened.case_id for n in mentions)


async def declare_the_caller_as_actor(client: httpx.AsyncClient) -> None:
    """The audit routes declare no row scope of their own; in this one shared test
    transaction the session would still name the previous caller as its actor (migration
    0040). A request in the caller's own scope declares the caller first."""
    assert (await client.get("/tickets")).status_code == 200


async def test_the_audit_export_carries_pseudonyms_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Exports: the audit export and the audit search (``auditor`` only) hold the case's
    records with the pseudonym id, never the subject; no record names both the case and
    any alias of the subject, and a search by the person finds no case."""
    with world():
        opened = await open_revealed(client, caller, session)
        use(caller, "aweber")
        await declare_the_caller_as_actor(client)
        exported = await client.get("/audit/export", params={"format": "jsonl"})
        assert exported.status_code == 200, exported.text
        lines = [line for line in exported.text.splitlines() if line.strip()]
        about_case = [line for line in lines if opened.case_id in line]
        assert about_case, "the case's events are audited"
        assert any("psn-" in line for line in about_case)
        for line in about_case:
            lowered = line.casefold()
            for alias in SUBJECT_ALIASES:
                assert alias.casefold() not in lowered, (alias, json.loads(line).get("action"))
        for params in (
            {"resource": f"entity:{SUBJECT}"},
            {"resourcePrefix": f"entity:{SUBJECT}"},
            {"resourcePrefix": "entity:user:u10227"},
            {"actorId": "u10227"},
        ):
            found = await client.get("/audit/records", params=params)
            assert found.status_code == 200, (params, found.text)
            assert no_case_in(found.text, opened.case_id), params
