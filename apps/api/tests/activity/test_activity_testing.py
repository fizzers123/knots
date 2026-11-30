"""LV-013: a work item tagged ``testing`` (canaries, rehearsals) notifies nobody."""

from sqlalchemy import Engine, text

from .helpers import Harness

TICKET = "SEC-INC-48213"


def tag_testing(engine: Engine, ticket_id: str) -> None:
    """As KNOTS tags canary items: ``app_rw`` in system scope (the only way in). The
    activity reset truncates ``users`` with ``CASCADE``, which empties the tag catalog, so
    the system tag of migration 0014 is put back first (as the owner)."""
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO tags (id, label, kind, color) "
                "VALUES ('testing', 'Test item', 'system', 'warning') ON CONFLICT DO NOTHING"
            )
        )
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL ROLE app_rw"))
        conn.execute(
            text(
                "SELECT set_config('vibesoar.system_scope', 'on', true), "
                "set_config('vibesoar.max_classification', 'cid', true)"
            )
        )
        conn.execute(
            text("INSERT INTO ticket_tags (ticket_id, tag_id) VALUES (:t, 'testing')"),
            {"t": ticket_id},
        )


def notifications(engine: Engine) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT count(*) FROM notifications")).scalar_one())


def test_mentions_on_a_testing_item_notify_nobody(api: Harness, seeded: Engine) -> None:
    tag_testing(seeded, TICKET)
    response = api.client.post(
        f"/api/v1/tickets/{TICKET}/comments", json={"textMd": "@avogel @msteiner please check."}
    )
    assert response.status_code == 201, response.text
    assert response.headers["X-Mentions-Not-Notified"] == "2"
    assert notifications(seeded) == 0


def test_mentions_on_a_real_item_still_notify(api: Harness, seeded: Engine) -> None:
    response = api.client.post(
        f"/api/v1/tickets/{TICKET}/comments", json={"textMd": "@avogel please check."}
    )
    assert response.status_code == 201, response.text
    assert notifications(seeded) == 1
