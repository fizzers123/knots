"""AN-105: a masked date takes the times around it along (``DATE_NEIGHBOURS``)."""

import pytest

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_policy.masking import (
    DATE_FIELDS,
    DATE_NEIGHBOURS,
    masks_dates,
    ticket_fields_to_mask,
)

OTHER_FIELDS = [f.value for f in TicketMaskedField if f.value not in DATE_FIELDS]


def test_the_dates_are_the_tickets_masked_dates() -> None:
    assert set(DATE_FIELDS) == {TicketMaskedField.UPDATED_AT, TicketMaskedField.CLOSED_AT}
    assert set(DATE_NEIGHBOURS) <= {f.value for f in TicketMaskedField}


@pytest.mark.parametrize("date", DATE_FIELDS)
@pytest.mark.parametrize("classification", list(Classification))
def test_a_masked_date_masks_the_sla_with_it(date: str, classification: Classification) -> None:
    names = ticket_fields_to_mask(classification, [date])
    assert masks_dates(names)
    assert "sla" in names
    assert names.count("sla") == 1


@pytest.mark.parametrize("classification", list(Classification))
def test_without_a_masked_date_nothing_is_added(classification: Classification) -> None:
    names = ticket_fields_to_mask(classification, ["title", "priority"])
    assert not masks_dates(names)
    assert "sla" not in names


def test_an_sla_already_named_is_named_once() -> None:
    names = ticket_fields_to_mask(Classification.CID, ["sla", "closedAt"])
    assert names.count("sla") == 1
    assert names[:2] == ["title", "descriptionMd"]


@pytest.mark.parametrize("name", OTHER_FIELDS)
def test_no_other_field_counts_as_a_date(name: str) -> None:
    assert not masks_dates([name])
