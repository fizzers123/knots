"""Security review findings of VS-014: one test group per finding.

- M2: mentions notify readers only;
- L9: cap and dedupe;
- M3: CID content means classification ``cid``;
- M4: html for every returned entry;
- M5: one rule query, reference cap, rate limits;
- M6: reading CID entries is audited.
"""

import asyncio

from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_api.activity.consumer import drain
from vibesoar_api.activity.ratelimit import COMMENT, PREVIEW, RateLimiter, get_rate_limiter
from vibesoar_contracts.enums import Classification, Role

from .helpers import Harness, principal

TICKET = "SEC-INC-48213"
COMMENTS = f"/api/v1/tickets/{TICKET}/comments"
FEED = f"/api/v1/tickets/{TICKET}/activity"
PREVIEW_URL = "/api/v1/markdown/preview"
RBAC_POLICY_VERSION = "code"
"""CF-021: every request names its RBAC version."""


def scalar(engine: Engine, sql: str, **params: object) -> object:
    with engine.connect() as conn:
        return conn.execute(text(sql), params).scalar_one()


def notified(engine: Engine) -> list[str]:
    with engine.connect() as conn:
        return list(
            conn.execute(text("SELECT user_id FROM notifications ORDER BY user_id")).scalars()
        )


def test_mention_of_user_without_reading_role_is_dropped(api: Harness, seeded: Engine) -> None:
    response = api.client.post(COMMENTS, json={"textMd": "@padmin @avogel"})
    assert response.status_code == 201
    assert notified(seeded) == ["avogel"]
    assert response.headers["X-Mentions-Not-Notified"] == "1"


def test_mention_of_someone_who_cannot_read_notifies_nobody(api: Harness, seeded: Engine) -> None:
    """Security review L1: a mention never hands out access, so an analyst outside the
    ticket's team is not notified (the mention stays in the text only)."""
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (id, display_name, roles) "
                "VALUES ('outsider', 'Out Sider', '{analyst_l2}')"
            )
        )
    response = api.client.post(COMMENTS, json={"textMd": "@outsider @avogel see this"})
    assert response.status_code == 201
    assert response.headers["X-Mentions-Not-Notified"] == "1"
    assert notified(seeded) == ["avogel"]


def test_mentions_on_confidential_ticket_notify_nobody(api: Harness, seeded: Engine) -> None:
    api.as_user(principal(max_classification=Classification.CONFIDENTIAL))
    url = "/api/v1/tickets/SEC-INC-40001/comments"
    assert api.client.post(url, json={"textMd": "@avogel @msteiner"}).status_code == 201
    assert notified(seeded) == []


def test_mentions_on_cid_ticket_notify_nobody(api: Harness, seeded: Engine) -> None:
    """Writing on a CID ticket needs cid clearance; a read grant never allows it (policy)."""
    api.as_user(principal(max_classification=Classification.CID))
    url = "/api/v1/tickets/SEC-INC-47702/comments"
    assert api.client.post(url, json={"textMd": "@avogel"}).status_code == 201
    assert notified(seeded) == []


def test_mention_notifications_are_capped_per_comment(api: Harness, seeded: Engine) -> None:
    with seeded.begin() as conn:
        for n in range(30):
            conn.execute(
                text("INSERT INTO users (id, display_name, roles) VALUES (:i, :n, '{analyst_l1}')"),
                {"i": f"user{n:02d}", "n": f"User {n}"},
            )
            conn.execute(
                text("INSERT INTO group_members (group_id, user_id) VALUES ('soc-l2', :i)"),
                {"i": f"user{n:02d}"},
            )
    body = " ".join(f"@user{n:02d}" for n in range(30))
    entry_id = api.client.post(COMMENTS, json={"textMd": body}).json()["id"]
    assert len(notified(seeded)) == 20
    api.client.patch(f"{COMMENTS}/{entry_id}", json={"textMd": body + " @avogel"})
    assert len(notified(seeded)) == 20


def test_re_adding_a_mention_in_an_edit_does_not_notify_again(api: Harness, seeded: Engine) -> None:
    entry_id = api.client.post(COMMENTS, json={"textMd": "@avogel look"}).json()["id"]
    api.client.patch(f"{COMMENTS}/{entry_id}", json={"textMd": "look"})
    api.client.patch(f"{COMMENTS}/{entry_id}", json={"textMd": "@avogel look again"})
    assert notified(seeded) == ["avogel"]


def test_cid_system_note_on_internal_ticket_is_classified_cid(
    api: Harness, seeded: Engine, async_engine: AsyncEngine
) -> None:
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO outbox (event_type, aggregate_type, aggregate_id, actor_id, payload) "
                "VALUES ('ticket.updated', 'ticket', :t, 'rkeller', "
                '\'{"containsCid": true, "fields": ["clientName"]}\')'
            ),
            {"t": TICKET},
        )
    asyncio.run(drain(async_engine))
    assert scalar(seeded, "SELECT classification FROM activity_entries") == "cid"
    assert api.client.get(FEED).json()["items"] == []
    api.as_user(principal(max_classification=Classification.CID))
    assert [e["classification"] for e in api.client.get(FEED).json()["items"]] == ["cid"]


def test_comment_on_cid_ticket_is_cid(api: Harness) -> None:
    api.as_user(principal(max_classification=Classification.CID))
    entry = api.client.post("/api/v1/tickets/SEC-INC-47702/comments", json={"textMd": "x"}).json()
    assert (entry["classification"], entry["containsCid"]) == ("cid", True)


def test_every_returned_entry_has_html_for_the_reader(api: Harness, seeded: Engine) -> None:
    """SEC-INC-40001 is confidential, above the reader's clearance: never a link."""
    body = "See SEC-INC-40001 and FW-REQ-31402 <script>x</script>"
    created = api.client.post(COMMENTS, json={"textMd": body}).json()
    assert created["html"] == api.client.post(PREVIEW_URL, json={"textMd": body}).json()["html"]
    assert 'href="/tickets/FW-REQ-31402"' in created["html"]
    assert "/tickets/SEC-INC-40001" not in created["html"]
    assert "<script" not in created["html"]

    edited = api.client.patch(f"{COMMENTS}/{created['id']}", json={"textMd": "#88"}).json()
    assert 'href="/rules/88"' in edited["html"]
    assert edited["version"] == 2

    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO activity_entries (ticket_id, kind, text_md) "
                "VALUES (:t, 'system', 'linked SEC-INC-40001')"
            ),
            {"t": TICKET},
        )
    items = api.client.get(FEED).json()["items"]
    assert [i["html"] for i in items] == [
        '<p><a href="/rules/88" class="ref ref-rule" rel="noopener noreferrer nofollow">'
        "#88</a></p>",
        "<p>linked SEC-INC-40001</p>",
    ]
    api.as_user(principal(grants=frozenset({"ticket:SEC-INC-40001"})))
    assert 'href="/tickets/SEC-INC-40001"' in api.client.get(FEED).json()["items"][1]["html"]


def test_rules_resolve_by_id_suffix_or_number_attribute(api: Harness, seeded: Engine) -> None:
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO entities (id, kind, display_name, attributes) VALUES "
                "('firewall_rule:edge-a', 'firewall_rule', 'Edge', '{\"number\": 7}'), "
                "('device:pc-99', 'device', 'PC', '{}')"
            )
        )
    html = api.client.post(PREVIEW_URL, json={"textMd": "#88 #7 #99 #1"}).json()["html"]
    assert 'href="/rules/88"' in html
    assert 'href="/rules/7"' in html
    assert 'href="/rules/99"' not in html
    assert 'href="/rules/1"' not in html


def test_references_beyond_the_cap_stay_text(api: Harness) -> None:
    body = "#88 " + " ".join(f"@user{n}" for n in range(150))
    html = api.client.post(PREVIEW_URL, json={"textMd": body}).json()["html"]
    assert html.count("<a ") == 100
    assert 'href="/rules/88"' in html
    assert 'href="/users/user149"' not in html


def test_comment_creation_is_rate_limited_per_user(api: Harness, seeded: Engine) -> None:
    clock = [0.0]
    limiter = RateLimiter(limits={COMMENT: 2, PREVIEW: 100}, clock=lambda: clock[0])
    api.app.dependency_overrides[get_rate_limiter] = lambda: limiter
    assert api.client.post(COMMENTS, json={"textMd": "1"}).status_code == 201
    assert api.client.post(COMMENTS, json={"textMd": "2"}).status_code == 201
    blocked = api.client.post(COMMENTS, json={"textMd": "3"})
    assert blocked.status_code == 429
    assert blocked.json()["code"] == "rate_limited"
    assert scalar(seeded, "SELECT count(*) FROM activity_entries") == 2

    api.as_user(principal("avogel", frozenset({Role.INCIDENT_RESPONDER})))
    assert api.client.post(COMMENTS, json={"textMd": "other user"}).status_code == 201

    api.as_user(principal())
    clock[0] = 61.0
    assert api.client.post(COMMENTS, json={"textMd": "later"}).status_code == 201


def test_preview_is_rate_limited(api: Harness) -> None:
    limiter = RateLimiter(limits={COMMENT: 100, PREVIEW: 3})
    api.app.dependency_overrides[get_rate_limiter] = lambda: limiter
    codes = [api.client.post(PREVIEW_URL, json={"textMd": "x"}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_default_limits_apply_through_the_setup_hook(api: Harness) -> None:
    for _ in range(31):
        response = api.client.post(PREVIEW_URL, json={"textMd": "x"})
    assert response.status_code == 200
    statuses = {api.client.post(COMMENTS, json={"textMd": "x"}).status_code for _ in range(31)}
    assert statuses == {201, 429}


def test_reading_cid_entries_emits_a_processed_read_event(
    api: Harness, seeded: Engine, async_engine: AsyncEngine
) -> None:
    api.as_user(principal(max_classification=Classification.CID))
    url = "/api/v1/tickets/SEC-INC-47702"
    entry_id = api.client.post(f"{url}/comments", json={"textMd": "client data"}).json()["id"]
    assert api.client.get(f"{url}/activity").status_code == 200

    with seeded.connect() as conn:
        event = conn.execute(
            text(
                "SELECT aggregate_id, actor_id, payload, activity_processed_at IS NOT NULL "
                "FROM outbox WHERE event_type = 'activity.read'"
            )
        ).one()
    assert event[0] == "SEC-INC-47702"
    assert event[1] == "rkeller"
    assert event[2] == {
        "ticketId": "SEC-INC-47702",
        "entryIds": [entry_id],
        "count": 1,
        "policyVersion": RBAC_POLICY_VERSION,
    }
    assert event[3] is True
    assert "client data" not in str(event[2])

    asyncio.run(drain(async_engine))
    assert scalar(seeded, "SELECT count(*) FROM activity_entries WHERE kind = 'system'") == 0


def test_reading_without_cid_entries_emits_no_read_event(api: Harness, seeded: Engine) -> None:
    api.client.post(COMMENTS, json={"textMd": "plain"})
    api.client.get(FEED)
    assert scalar(seeded, "SELECT count(*) FROM outbox WHERE event_type = 'activity.read'") == 0
