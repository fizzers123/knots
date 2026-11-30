"""Comments: create, edit within 15 minutes, audit payloads, mentions, access."""

import hashlib
from datetime import timedelta

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.enums import Classification, Role

from .helpers import Harness, principal

TICKET = "SEC-INC-48213"
URL = f"/api/v1/tickets/{TICKET}/comments"
RBAC_POLICY_VERSION = "code"
"""CF-021: every request names its RBAC version."""


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def versions(engine: Engine, entry_id: str) -> list[tuple[object, ...]]:
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT id, version, text_md, classification, contains_cid, edited_by "
                "FROM activity_entry_versions WHERE entry_id = :e ORDER BY version"
            ),
            {"e": entry_id},
        )
        return [tuple(r) for r in rows]


def events(engine: Engine, event_type: str) -> list[dict[str, object]]:
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT payload FROM outbox WHERE event_type = :t ORDER BY id"), {"t": event_type}
        )
        return [dict(r[0]) for r in rows]


def post(api: Harness, body: str, ticket: str = TICKET) -> dict[str, object]:
    response = api.client.post(f"/api/v1/tickets/{ticket}/comments", json={"textMd": body})
    assert response.status_code == 201, response.text
    data: dict[str, object] = response.json()
    return data


def test_create_stores_raw_markdown_and_emits_event(api: Harness, seeded: Engine) -> None:
    body = "Isolation confirmed. Next: **reset password** <b>raw</b>"
    data = post(api, body)

    entry = ActivityEntry.model_validate(data)
    assert entry.kind == "comment"
    assert entry.actor_id == "rkeller"
    assert entry.text_md == body
    assert entry.created_at == api.now
    assert entry.edited_at is None
    with seeded.connect() as conn:
        stored = conn.execute(
            text("SELECT text_md, classification FROM activity_entries WHERE id = :i"),
            {"i": entry.id},
        ).one()
    assert stored == (body, "internal")

    [payload] = events(seeded, "comment.created")
    assert payload == {
        "ticketId": TICKET,
        "entryId": entry.id,
        "version": 1,
        "visibility": "internal",
        "textSha256": sha(body),
        "mentions": [],
        "mentionsNotNotified": 0,
        "policyVersion": RBAC_POLICY_VERSION,
    }


def test_exactly_one_event_per_create(api: Harness, seeded: Engine) -> None:
    post(api, "one")
    post(api, "two")
    with seeded.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM outbox")).scalar_one() == 2


def test_max_length_is_20000(api: Harness) -> None:
    assert api.client.post(URL, json={"textMd": "x" * 20_000}).status_code == 201
    response = api.client.post(URL, json={"textMd": "x" * 20_001})
    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"
    assert "xxxx" not in response.text


@pytest.mark.parametrize("body", [{"textMd": ""}, {"textMd": "   "}, {}, {"textMd": "a", "x": 1}])
def test_invalid_bodies_are_rejected(api: Harness, body: dict[str, object]) -> None:
    assert api.client.post(URL, json=body).status_code == 422


def test_invalid_ticket_id_is_rejected(api: Harness) -> None:
    response = api.client.post("/api/v1/tickets/48213/comments", json={"textMd": "x"})
    assert response.status_code == 422


def test_unknown_ticket_is_404(api: Harness) -> None:
    response = api.client.post("/api/v1/tickets/SEC-INC-99999/comments", json={"textMd": "x"})
    assert response.status_code == 404


def test_ticket_above_clearance_is_404(api: Harness, seeded: Engine) -> None:
    outside_the_cid_tickets_group = principal(group_ids=frozenset())
    api.as_user(outside_the_cid_tickets_group)
    response = api.client.post("/api/v1/tickets/SEC-INC-47702/comments", json={"textMd": "x"})
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"
    with seeded.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM activity_entries")).scalar_one() == 0


def test_masked_cid_reader_may_not_comment(api: Harness, seeded: Engine) -> None:
    """SOC L2 reads its CID ticket masked (bug 5), but a masked read never writes."""
    response = api.client.post("/api/v1/tickets/SEC-INC-47702/comments", json={"textMd": "x"})
    assert response.status_code == 403
    with seeded.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM activity_entries")).scalar_one() == 0


def test_cid_ticket_with_grant_marks_comment(api: Harness) -> None:
    """A read grant never allows writing (policy); a cid-cleared member of the group may."""
    api.as_user(principal(max_classification=Classification.CID))
    entry = ActivityEntry.model_validate(post(api, "client call noted", "SEC-INC-47702"))
    assert entry.classification is Classification.CID
    assert entry.contains_cid is True


def test_auditor_may_not_comment(api: Harness) -> None:
    api.as_user(principal("aaudit", frozenset({Role.AUDITOR})))
    response = api.client.post(URL, json={"textMd": "x"})
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


def test_platform_admin_sees_no_business_data(api: Harness) -> None:
    api.as_user(principal("padmin", frozenset({Role.PLATFORM_ADMIN})))
    assert api.client.post(URL, json={"textMd": "x"}).status_code == 404


def test_unauthenticated_is_401(api: Harness) -> None:
    api.as_user(None)
    response = api.client.post(URL, json={"textMd": "x"})
    assert response.status_code == 401
    assert response.json()["code"] == "unauthenticated"


def notifications(engine: Engine) -> list[tuple[object, ...]]:
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT user_id, kind, ticket_id, actor_id FROM notifications ORDER BY user_id")
        )
        return [tuple(r) for r in rows]


def test_mentions_create_notifications_without_content(api: Harness, seeded: Engine) -> None:
    post(api, "@avogel @msteiner please check. @rkeller @old.user @nobody `@aaudit`")
    assert notifications(seeded) == [
        ("avogel", "mention", TICKET, "rkeller"),
        ("msteiner", "mention", TICKET, "rkeller"),
    ]
    with seeded.connect() as conn:
        columns = conn.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'notifications'"
            )
        ).scalars()
        assert set(columns) == {
            "id",
            "user_id",
            "kind",
            "ticket_id",
            "actor_id",
            "created_at",
            "read_at",
        }
    [payload] = events(seeded, "comment.created")
    assert payload["mentions"] == ["avogel", "msteiner"]


def test_no_notification_for_self_inactive_unknown_or_code(api: Harness, seeded: Engine) -> None:
    post(api, "@rkeller @old.user @nobody `@avogel`\n\n```\n@msteiner\n```")
    assert notifications(seeded) == []


def test_edit_notifies_only_new_mentions(api: Harness, seeded: Engine) -> None:
    entry_id = post(api, "@avogel look")["id"]
    response = api.client.patch(f"{URL}/{entry_id}", json={"textMd": "@avogel @msteiner look"})
    assert response.status_code == 200
    assert [n[0] for n in notifications(seeded)] == ["avogel", "msteiner"]


def test_edit_within_window_keeps_previous_version(api: Harness, seeded: Engine) -> None:
    created = post(api, "first")
    entry_id = created["id"]
    api.now += timedelta(minutes=5)
    response = api.client.patch(f"{URL}/{entry_id}", json={"textMd": "second"})
    assert response.status_code == 200
    entry = ActivityEntry.model_validate(response.json())
    assert entry.text_md == "second"
    assert entry.edited_at == api.now
    assert entry.created_at == api.now - timedelta(minutes=5)

    api.now += timedelta(minutes=5)
    assert api.client.patch(f"{URL}/{entry_id}", json={"textMd": "third"}).status_code == 200

    assert api.client.get(f"/api/v1/tickets/{TICKET}/activity").json()["items"][0]["version"] == 3

    kept = versions(seeded, str(entry_id))
    assert [(v[1], v[2], v[3], v[4], v[5]) for v in kept] == [
        (1, "first", "internal", False, "rkeller"),
        (2, "second", "internal", False, "rkeller"),
    ]
    first, second = events(seeded, "comment.edited")
    assert first == {
        "ticketId": TICKET,
        "entryId": entry_id,
        "version": 2,
        "previousVersion": 1,
        "previousVersionId": str(kept[0][0]),
        "previousTextSha256": sha("first"),
        "textSha256": sha("second"),
        "mentions": [],
        "mentionsNotNotified": 0,
        "policyVersion": "code",
    }
    assert second["version"] == 3
    assert second["previousVersion"] == 2
    assert second["previousVersionId"] == str(kept[1][0])
    assert second["previousTextSha256"] == sha("second")


def test_outbox_never_carries_comment_text(api: Harness, seeded: Engine) -> None:
    entry_id = post(api, "secret-ish first text")["id"]
    api.client.patch(f"{URL}/{entry_id}", json={"textMd": "secret-ish second text"})
    with seeded.connect() as conn:
        payloads = conn.execute(text("SELECT payload::text FROM outbox")).scalars().all()
    assert len(payloads) == 2
    for payload in payloads:
        assert "secret-ish" not in payload
        assert "previousTextMd" not in payload


def test_edit_at_exactly_15_minutes_is_allowed(api: Harness) -> None:
    entry_id = post(api, "first")["id"]
    api.now += timedelta(minutes=15)
    assert api.client.patch(f"{URL}/{entry_id}", json={"textMd": "late"}).status_code == 200


def test_edit_after_15_minutes_is_409(api: Harness, seeded: Engine) -> None:
    entry_id = post(api, "first")["id"]
    api.now += timedelta(minutes=15, seconds=1)
    response = api.client.patch(f"{URL}/{entry_id}", json={"textMd": "too late"})
    assert response.status_code == 409
    assert response.json() == {
        "code": "conflict",
        "message": "Comments can only be edited within 15 minutes",
        "details": {"editWindowMinutes": 15},
    }
    with seeded.connect() as conn:
        stored = conn.execute(
            text("SELECT text_md, edited_at FROM activity_entries WHERE id = :i"), {"i": entry_id}
        ).one()
    assert stored == ("first", None)
    assert events(seeded, "comment.edited") == []


def test_unchanged_edit_emits_nothing(api: Harness, seeded: Engine) -> None:
    entry_id = post(api, "same")["id"]
    response = api.client.patch(f"{URL}/{entry_id}", json={"textMd": "same"})
    assert response.status_code == 200
    assert response.json()["editedAt"] is None
    assert events(seeded, "comment.edited") == []


def test_only_the_author_may_edit(api: Harness, seeded: Engine) -> None:
    entry_id = post(api, "mine")["id"]
    api.as_user(principal("avogel", frozenset({Role.INCIDENT_RESPONDER})))
    response = api.client.patch(f"{URL}/{entry_id}", json={"textMd": "hijacked"})
    assert response.status_code == 403
    assert events(seeded, "comment.edited") == []


def test_author_who_lost_comment_role_may_not_edit(api: Harness) -> None:
    entry_id = post(api, "mine")["id"]
    api.as_user(principal("rkeller", frozenset({Role.AUDITOR})))
    assert api.client.patch(f"{URL}/{entry_id}", json={"textMd": "x"}).status_code == 403


def test_edit_unknown_entry_is_404(api: Harness) -> None:
    missing = "00000000-0000-4000-8000-000000000000"
    assert api.client.patch(f"{URL}/{missing}", json={"textMd": "x"}).status_code == 404


def test_edit_with_invalid_entry_id_is_422(api: Harness) -> None:
    assert api.client.patch(f"{URL}/not-a-uuid", json={"textMd": "x"}).status_code == 422


def test_edit_through_another_ticket_is_404(api: Harness) -> None:
    entry_id = post(api, "first")["id"]
    other = f"/api/v1/tickets/FW-REQ-31402/comments/{entry_id}"
    assert api.client.patch(other, json={"textMd": "x"}).status_code == 404


def test_system_notes_cannot_be_edited(api: Harness, seeded: Engine) -> None:
    with seeded.begin() as conn:
        note_id = conn.execute(
            text(
                "INSERT INTO activity_entries (ticket_id, kind, actor_id, text_md) "
                "VALUES (:t, 'system', 'rkeller', 'R. Keller created this ticket') RETURNING id"
            ),
            {"t": TICKET},
        ).scalar_one()
    response = api.client.patch(f"{URL}/{note_id}", json={"textMd": "rewritten"})
    assert response.status_code == 404


def test_edit_of_cid_comment_keeps_hash_but_no_text_in_outbox(api: Harness, seeded: Engine) -> None:
    api.as_user(principal(max_classification=Classification.CID))
    url = "/api/v1/tickets/SEC-INC-47702/comments"
    entry_id = post(api, "client name noted", "SEC-INC-47702")["id"]
    assert api.client.patch(f"{url}/{entry_id}", json={"textMd": "redacted"}).status_code == 200
    [payload] = events(seeded, "comment.edited")
    assert payload["previousTextSha256"] == sha("client name noted")
    assert "client name noted" not in str(payload)
    [kept] = versions(seeded, str(entry_id))
    assert kept[1:] == (1, "client name noted", "cid", True, "rkeller")
    assert payload["previousVersionId"] == str(kept[0])


def test_versions_are_append_only(api: Harness, seeded: Engine) -> None:
    entry_id = post(api, "first")["id"]
    api.client.patch(f"{URL}/{entry_id}", json={"textMd": "second"})
    for statement in (
        "UPDATE activity_entry_versions SET text_md = 'forged'",
        "DELETE FROM activity_entry_versions",
    ):
        with pytest.raises(DBAPIError), seeded.begin() as conn:
            conn.execute(text(statement))
    assert versions(seeded, str(entry_id))[0][2] == "first"
