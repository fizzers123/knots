"""NFR-07: classification and CID markers exist on Ticket and ActivityEntry."""

from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.tickets import Ticket


def test_ticket_has_classification_and_cid_fields() -> None:
    assert {"classification", "cid_fields"} <= set(Ticket.model_fields)
    assert Ticket.model_fields["classification"].is_required()


def test_activity_entry_has_classification_and_cid_marker() -> None:
    assert {"classification", "contains_cid"} <= set(ActivityEntry.model_fields)


def test_classification_values_are_binding() -> None:
    assert [c.value for c in Classification] == ["internal", "confidential", "cid"]
