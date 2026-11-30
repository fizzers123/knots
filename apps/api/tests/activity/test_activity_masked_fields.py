"""AN-083: an activity entry names what it masks (``maskedFields``), so the web shows the
placeholder from that list and never compares the text with the marker.

A masked read of the CID ticket (SOC L2 without ``cid.reveal``, bug 5) gets the text, the
references and a comment's files named; a cleared reader gets an empty list; a real text
that equals the marker is not named."""

from sqlalchemy import Engine, text

from vibesoar_contracts.enums import Classification
from vibesoar_policy import CID_MASK

from .helpers import Harness, principal

CID_TICKET = "SEC-INC-47702"
INTERNAL_TICKET = "SEC-INC-48213"
CLEARED = principal(max_classification=Classification.CID)
MASKED_READER = principal()


def _feed(api: Harness, ticket_id: str) -> list[dict[str, object]]:
    response = api.client.get(f"/api/v1/tickets/{ticket_id}/activity")
    assert response.status_code == 200, response.text
    items: list[dict[str, object]] = response.json()["items"]
    return items


def test_a_masked_comment_names_its_text_references_and_files(api: Harness) -> None:
    api.as_user(CLEARED)
    created = api.client.post(
        f"/api/v1/tickets/{CID_TICKET}/comments", json={"textMd": "Demo Client A called"}
    )
    assert created.status_code == 201, created.text
    assert created.json()["maskedFields"] == [], "the author reads what they wrote"

    api.as_user(MASKED_READER)
    [entry] = _feed(api, CID_TICKET)
    assert entry["textMd"] == CID_MASK
    assert entry["maskedFields"] == ["textMd", "entityRef", "eventRef", "attachments"]
    assert (entry["entityRef"], entry["eventRef"], entry["attachments"]) == (None, None, [])

    api.as_user(CLEARED)
    [entry] = _feed(api, CID_TICKET)
    assert (entry["textMd"], entry["maskedFields"]) == ("Demo Client A called", [])


def test_a_masked_system_note_names_its_text_and_references(api: Harness, seeded: Engine) -> None:
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO activity_entries (ticket_id, kind, text_md, entity_ref, "
                "event_ref, classification) VALUES (:t, 'system', 'Client note', "
                "'firewall_rule:fw-zh-01-88', 'evt-1', 'internal')"
            ),
            {"t": CID_TICKET},
        )
    api.as_user(MASKED_READER)
    [entry] = _feed(api, CID_TICKET)
    assert entry["maskedFields"] == ["textMd", "entityRef", "eventRef"]
    assert (entry["textMd"], entry["entityRef"], entry["eventRef"]) == (CID_MASK, None, None)

    api.as_user(CLEARED)
    [entry] = _feed(api, CID_TICKET)
    assert entry["maskedFields"] == []
    assert entry["entityRef"] == "firewall_rule:fw-zh-01-88"


def test_a_real_text_that_reads_like_the_marker_is_not_named(api: Harness) -> None:
    created = api.client.post(
        f"/api/v1/tickets/{INTERNAL_TICKET}/comments", json={"textMd": CID_MASK}
    )
    assert created.status_code == 201, created.text
    [entry] = _feed(api, INTERNAL_TICKET)
    assert (entry["textMd"], entry["maskedFields"]) == (CID_MASK, [])
