"""Helpers shared by the activity tests."""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification, Role

T0 = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)
SET_ROLE_APP_RW = text("SET LOCAL ROLE app_rw")
"""Row level security filters every role except the owner the tests connect as."""


def principal(
    user_id: str = "rkeller",
    roles: frozenset[Role] = frozenset({Role.ANALYST_L2}),
    max_classification: Classification = Classification.INTERNAL,
    grants: frozenset[str] = frozenset(),
    group_ids: frozenset[str] = frozenset({"soc-l2"}),
) -> Principal:
    """A caller in SOC L2, the group of every test ticket (``conftest.TICKETS``).

    The feed follows the ticket read decision (``can(ticket.read)``: assignment group,
    assignee, requester...), so a caller needs a relation to the ticket like in the realm,
    where ``rkeller`` is in ``soc-l2``. ``group_ids=frozenset()`` makes an outsider.
    """
    return Principal(
        user_id=user_id,
        display_name=user_id,
        roles=roles,
        group_ids=group_ids,
        max_classification=max_classification,
        grants=grants,
    )


@dataclass
class Harness:
    app: FastAPI
    client: TestClient
    caller: Principal | None = field(default_factory=principal)
    now: datetime = T0

    def as_user(self, caller: Principal | None) -> "Harness":
        self.caller = caller
        return self
