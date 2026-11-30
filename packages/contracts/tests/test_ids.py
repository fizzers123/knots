import pytest

from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.ids import TICKET_PREFIX, ticket_type_for_id


def test_every_ticket_type_has_a_unique_prefix() -> None:
    assert set(TICKET_PREFIX) == set(TicketType)
    assert len(set(TICKET_PREFIX.values())) == len(TICKET_PREFIX)


@pytest.mark.parametrize("ticket_type", list(TicketType))
def test_prefix_round_trips(ticket_type: TicketType) -> None:
    assert ticket_type_for_id(f"{TICKET_PREFIX[ticket_type]}-48213") is ticket_type


@pytest.mark.parametrize("bad", ["INC-48213", "SEC-XYZ-48213", "SEC-INC-12", "sec-inc-48213"])
def test_rejects_unknown_or_malformed_ids(bad: str) -> None:
    with pytest.raises(ValueError, match="ticket"):
        ticket_type_for_id(bad)
