"""The team tag catalog of the demo seed (LV-014)."""

from collections import Counter

from vibesoar_contracts.tags import MAX_TAGS_PER_TICKET, SYSTEM_TAGS, Tag
from vibesoar_db.seed.demo import org, tags, tickets
from vibesoar_db.seed.demo.live import MIGRATED_HISTORY
from vibesoar_db.seed.demo.rows import build


def test_catalog_has_six_to_eight_valid_team_tags() -> None:
    rows = tags.tag_rows()
    assert 6 <= len(rows) <= 8
    for row in rows:
        Tag.model_validate(row)
    assert not {r["id"] for r in rows} & SYSTEM_TAGS
    assert any(not r["active"] for r in rows), "one retired tag shows the active flag"


def test_every_seeded_ticket_tag_names_a_seeded_ticket_tag_and_person() -> None:
    ticket_ids = {t.id for t in tickets.TICKETS}
    catalog = {t.id for t in tags.CATALOG}
    users = {u.id for u in org.USERS}
    for entry in tags.TICKET_TAGS:
        assert entry.ticket_id in ticket_ids, entry
        assert entry.tag_id in catalog, entry
        assert entry.added_by in users, entry
    pairs = [(t.ticket_id, t.tag_id) for t in tags.TICKET_TAGS]
    assert len(pairs) == len(set(pairs))
    per_ticket = Counter(t.ticket_id for t in tags.TICKET_TAGS)
    assert max(per_ticket.values()) <= MAX_TAGS_PER_TICKET


def test_rows_skip_work_items_the_seed_does_not_have() -> None:
    created = {t.id: t.created_at for t in tickets.TICKETS}
    assert len(tags.ticket_tag_rows(created)) == len(tags.TICKET_TAGS)
    only_one = {"SEC-INC-48243": created["SEC-INC-48243"]}
    rows = tags.ticket_tag_rows(only_one)
    assert {r["tag_id"] for r in rows} == {"ddos", "regulator-visible"}
    assert {r["added_at"] for r in rows} == {created["SEC-INC-48243"] + tags.TAGGED_AFTER}


def test_every_seeded_work_item_is_migrated_history() -> None:
    """LV-020: the system tag on every seeded work item, set by KNOTS (no person)."""
    rows = {t.model.__tablename__: t.rows for t in build()}
    migrated = [r for r in rows["ticket_tags"] if r["tag_id"] == MIGRATED_HISTORY]
    assert {r["ticket_id"] for r in migrated} == {r["id"] for r in rows["tickets"]}
    assert all(r["added_by"] is None for r in migrated)
    assert MIGRATED_HISTORY in SYSTEM_TAGS
    catalog = {t.model.__tablename__: t.rows for t in build("catalog")}
    assert not [r for r in catalog["ticket_tags"] if r["tag_id"] == MIGRATED_HISTORY]
