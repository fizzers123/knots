"""Feed filters, pagination, classification, preview, references and the XSS suite."""

from datetime import timedelta

import pytest
from sqlalchemy import Engine, text

from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ids import TICKET_ID_PATTERN, TICKET_PREFIX
from vibesoar_contracts.routes import ROUTES
from vibesoar_markdown import TICKET_PATTERN, render
from vibesoar_markdown.checks import inert_problems

from .helpers import Harness, principal

TICKET = "SEC-INC-48213"
FEED = f"/api/v1/tickets/{TICKET}/activity"
PREVIEW = "/api/v1/markdown/preview"


def add_note(engine: Engine, body: str, minutes: int, classification: str = "internal") -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO activity_entries (ticket_id, kind, text_md, classification, "
                "created_at) VALUES (:t, 'system', :b, :c, "
                "timestamptz '2026-10-27 07:42+00' + make_interval(mins => :m))"
            ),
            {"t": TICKET, "b": body, "c": classification, "m": minutes},
        )


def feed(api: Harness, **params: str | int) -> Page[ActivityEntry]:
    response = api.client.get(FEED, params=params)
    assert response.status_code == 200, response.text
    return Page[ActivityEntry].model_validate(response.json())


@pytest.fixture
def mixed(api: Harness, seeded: Engine) -> Harness:
    add_note(seeded, "KNOTS created this ticket", -10)
    api.client.post(f"{FEED[:-9]}/comments", json={"textMd": "first comment"})
    add_note(seeded, "R. Keller changed the state to contained", 1)
    api.now += timedelta(minutes=2)
    api.client.post(f"{FEED[:-9]}/comments", json={"textMd": "second comment"})
    return api


def test_routes_match_the_contract(api: Harness) -> None:
    schema = api.app.openapi()
    for op in ("listActivity", "createComment", "updateComment", "previewMarkdown"):
        [route] = [r for r in ROUTES if r.operation_id == op]
        operation = schema["paths"][route.full_path][route.method.lower()]
        assert operation["operationId"] == op
        assert str(route.status_code) in operation["responses"]


def test_markdown_ticket_pattern_matches_the_contract() -> None:
    assert f"^{TICKET_PATTERN}$" == TICKET_ID_PATTERN.replace("(", "(?:", 1)
    for prefix in TICKET_PREFIX.values():
        assert prefix.split("-")[0] in TICKET_PATTERN


def test_feed_is_chronological_with_all_kinds(mixed: Harness) -> None:
    page = feed(mixed)
    assert [e.text_md for e in page.items] == [
        "KNOTS created this ticket",
        "first comment",
        "R. Keller changed the state to contained",
        "second comment",
    ]
    assert page.total == 4
    assert page.next_cursor is None


def test_filter_comments(mixed: Harness) -> None:
    page = feed(mixed, filter="comments")
    assert [e.kind for e in page.items] == ["comment", "comment"]
    assert page.total == 2


def test_filter_history(mixed: Harness) -> None:
    page = feed(mixed, filter="history")
    assert [e.kind for e in page.items] == ["system", "system"]


def test_unknown_filter_is_422(mixed: Harness) -> None:
    assert mixed.client.get(FEED, params={"filter": "everything"}).status_code == 422


def test_pagination_with_cursor(mixed: Harness) -> None:
    first = feed(mixed, limit=3)
    assert len(first.items) == 3
    assert first.next_cursor is not None
    second = feed(mixed, limit=3, cursor=first.next_cursor)
    assert [e.text_md for e in second.items] == ["second comment"]
    assert second.next_cursor is None
    assert {e.id for e in first.items}.isdisjoint({e.id for e in second.items})


@pytest.mark.parametrize("cursor", ["garbage!", "W10", "WyJ4IiwgInkiXQ"])
def test_invalid_cursor_is_422(mixed: Harness, cursor: str) -> None:
    response = mixed.client.get(FEED, params={"cursor": cursor})
    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"


def test_limit_bounds(mixed: Harness) -> None:
    assert mixed.client.get(FEED, params={"limit": 0}).status_code == 422
    assert mixed.client.get(FEED, params={"limit": 201}).status_code == 422


def test_entries_above_clearance_are_hidden(api: Harness, seeded: Engine) -> None:
    add_note(seeded, "visible", 0)
    add_note(seeded, "confidential note", 1, "confidential")
    assert [e.text_md for e in feed(api).items] == ["visible"]
    api.as_user(principal(max_classification=Classification.CONFIDENTIAL))
    assert [e.text_md for e in feed(api).items] == ["visible", "confidential note"]


def test_feed_of_hidden_ticket_is_404(api: Harness) -> None:
    assert api.client.get("/api/v1/tickets/SEC-INC-40001/activity").status_code == 404
    assert api.client.get("/api/v1/tickets/SEC-INC-99999/activity").status_code == 404


def test_auditor_reads_the_feed(mixed: Harness) -> None:
    mixed.as_user(principal("aaudit", frozenset({Role.AUDITOR})))
    assert feed(mixed).total == 4


def test_feed_requires_authentication(api: Harness) -> None:
    api.as_user(None)
    assert api.client.get(FEED).status_code == 401


def preview(api: Harness, body: str, ticket: str | None = TICKET) -> str:
    payload: dict[str, str] = {"textMd": body}
    if ticket is not None:
        payload["ticketId"] = ticket
    response = api.client.post(PREVIEW, json=payload)
    assert response.status_code == 200, response.text
    html: str = response.json()["html"]
    return html


def test_preview_links_visible_references(api: Harness) -> None:
    html = preview(api, "Rule #88 is wider than FW-REQ-31402 asked for. @avogel please check.")
    assert html == (
        '<p>Rule <a href="/rules/88" class="ref ref-rule" rel="noopener noreferrer nofollow">'
        "#88</a> is wider than "
        '<a href="/tickets/FW-REQ-31402" class="ref ref-ticket" '
        'rel="noopener noreferrer nofollow">FW-REQ-31402</a> asked for. '
        '<a href="/users/avogel" class="ref ref-mention" rel="noopener noreferrer nofollow">'
        "@avogel</a> please check.</p>"
    )


def test_preview_does_not_link_what_the_reader_may_not_see(api: Harness) -> None:
    """Outside SOC L2 the CID ticket is not even read masked (bug 5)."""
    outside_soc_l2 = principal(group_ids=frozenset())
    api.as_user(outside_soc_l2)
    html = preview(api, "SEC-INC-47702 SEC-INC-40001 SEC-INC-99999 #99", ticket=None)
    assert "<a" not in html
    assert "SEC-INC-47702" in html


def test_preview_does_not_reveal_whether_a_login_exists(api: Harness) -> None:
    """Mentions link on syntax alone: existing, inactive and unknown logins look the same."""
    html = preview(api, "@avogel @old.user @nobody")
    for login in ("avogel", "old.user", "nobody"):
        assert f'<a href="/users/{login}" class="ref ref-mention"' in html
    assert html == preview(api, "@avogel @old.user @nobody", ticket=None)


def test_preview_links_granted_ticket(api: Harness) -> None:
    api.as_user(principal(grants=frozenset({"ticket:SEC-INC-47702"})))
    assert 'href="/tickets/SEC-INC-47702"' in preview(api, "see SEC-INC-47702")


def test_platform_admin_gets_no_ticket_or_rule_links(api: Harness) -> None:
    api.as_user(principal("padmin", frozenset({Role.PLATFORM_ADMIN})))
    html = preview(api, "SEC-INC-48213 #88", ticket=None)
    assert "<a" not in html


def test_preview_for_hidden_ticket_is_404(api: Harness) -> None:
    api.as_user(principal(group_ids=frozenset()))
    response = api.client.post(PREVIEW, json={"textMd": "x", "ticketId": "SEC-INC-47702"})
    assert response.status_code == 404


def test_preview_requires_authentication(api: Harness) -> None:
    api.as_user(None)
    assert api.client.post(PREVIEW, json={"textMd": "x"}).status_code == 401


def test_preview_rejects_too_long_input(api: Harness) -> None:
    assert api.client.post(PREVIEW, json={"textMd": "x" * 20_001}).status_code == 422


def test_preview_equals_render_of_the_stored_comment(api: Harness) -> None:
    body = "- [x] isolate LAPTOP-ZH-0412\n- [ ] narrow #88\n\n```\ncode SEC-INC-48213\n```"
    created = api.client.post(f"/api/v1/tickets/{TICKET}/comments", json={"textMd": body})
    stored = feed(api).items[0].text_md
    assert created.json()["textMd"] == stored == body
    html = preview(api, stored)
    assert html == preview(api, body)
    assert html == render(stored, lambda ref: ref.key == "88")


XSS = [
    "<script>alert(1)</script>",
    "[x](javascript:alert(1))",
    "<javascript:alert(1)>",
    "<img src=x onerror=alert(1)>",
    "![x](https://evil.example/x.png)",
    "<svg onload=alert(1)><script>alert(1)</script></svg>",
    "SEC-INC-48213<img src=x onerror=alert(1)> @avogel<svg/onload=alert(1)>",
]


@pytest.mark.parametrize("payload", XSS)
def test_xss_suite_is_inert_through_the_api(api: Harness, payload: str) -> None:
    created = api.client.post(f"/api/v1/tickets/{TICKET}/comments", json={"textMd": payload})
    assert created.status_code == 201
    html = preview(api, created.json()["textMd"])
    assert inert_problems(html) == [], html
    for tag in ("<script", "<img", "<svg"):
        assert tag not in html.lower()
