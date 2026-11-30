"""Bug 4 (security): the feed and comments use the tickets module's read decision.

``GET /tickets/{id}/activity`` used to answer 200 with the entries of any ticket whose
classification the caller was cleared for, even outside their scope (no group, not
assignee, requester or data owner). It must answer 404 like ``getTicket``.
"""

from sqlalchemy import Engine, text

from vibesoar_contracts.enums import Role

from .helpers import Harness, principal

TICKET = "SEC-INC-48213"
FEED = f"/api/v1/tickets/{TICKET}/activity"
COMMENTS = f"/api/v1/tickets/{TICKET}/comments"
OUTSIDER = principal("avogel", frozenset({Role.ANALYST_L1}), group_ids=frozenset())
"""Cleared for the (internal) ticket, but not in SOC L2 and not involved."""


def _seed_entry(seeded: Engine) -> None:
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO activity_entries (ticket_id, kind, text_md) "
                "VALUES (:t, 'system', 'secret triage note')"
            ),
            {"t": TICKET},
        )


def test_feed_of_an_unreadable_ticket_is_404(api: Harness, seeded: Engine) -> None:
    """The same answer as for a ticket that does not exist: nothing to probe."""
    _seed_entry(seeded)
    soc_l2_reads_it = api.client.get(FEED)
    assert soc_l2_reads_it.status_code == 200
    api.as_user(OUTSIDER)
    response = api.client.get(FEED)
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"
    assert "secret triage note" not in response.text
    missing = api.client.get("/api/v1/tickets/SEC-INC-99999/activity")
    assert missing.status_code == 404
    assert missing.json() == response.json()


def test_comment_on_an_unreadable_ticket_is_404_and_writes_nothing(
    api: Harness, seeded: Engine
) -> None:
    api.as_user(OUTSIDER)
    response = api.client.post(COMMENTS, json={"textMd": "hello"})
    assert response.status_code == 404
    with seeded.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM activity_entries")).scalar_one() == 0
        assert (
            conn.execute(
                text("SELECT count(*) FROM outbox WHERE event_type = 'comment.created'")
            ).scalar_one()
            == 0
        )


def test_edit_and_preview_on_an_unreadable_ticket_are_404(api: Harness) -> None:
    entry_id = api.client.post(COMMENTS, json={"textMd": "mine"}).json()["id"]
    author_moved_out_of_soc_l2 = principal(group_ids=frozenset())
    api.as_user(author_moved_out_of_soc_l2)
    assert api.client.patch(f"{COMMENTS}/{entry_id}", json={"textMd": "x"}).status_code == 404
    preview = api.client.post("/api/v1/markdown/preview", json={"textMd": "x", "ticketId": TICKET})
    assert preview.status_code == 404


def test_reader_without_comment_scope_may_read_but_not_comment(api: Harness) -> None:
    """The requester reads the ticket (INVOLVED) and may comment; an auditor reads only."""
    api.as_user(principal("aaudit", frozenset({Role.AUDITOR}), group_ids=frozenset()))
    assert api.client.get(FEED).status_code == 200
    assert api.client.post(COMMENTS, json={"textMd": "x"}).status_code == 403


def test_references_link_only_tickets_the_reader_may_read(api: Harness) -> None:
    """SEC-INC-48213 is internal and in SOC L2 here; an outsider gets no link to it.

    GP-009 changed the subject (was FW-REQ-31402): every SOC role reads every firewall
    ticket, so the outsider, an analyst, gets that link now.
    """
    api.as_user(OUTSIDER)
    html = api.client.post("/api/v1/markdown/preview", json={"textMd": "SEC-INC-48213"}).json()
    assert "<a" not in html["html"]
    html = api.client.post("/api/v1/markdown/preview", json={"textMd": "FW-REQ-31402"}).json()
    assert 'href="/tickets/FW-REQ-31402"' in html["html"]
    api.as_user(principal())
    html = api.client.post("/api/v1/markdown/preview", json={"textMd": "SEC-INC-48213"}).json()
    assert 'href="/tickets/SEC-INC-48213"' in html["html"]
