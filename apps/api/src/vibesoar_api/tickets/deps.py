"""Shared FastAPI dependencies of the ticketing routes (also used by ``queues``)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Path
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import get_authorized_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.ids import TicketId
from vibesoar_contracts.routes import ROUTES, Route


def get_now() -> datetime:
    """The request's clock. Tests override it to get fixed SLA due times."""
    return datetime.now(UTC)


SessionDep = Annotated[AsyncSession, Depends(get_authorized_session, scope="function")]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
NowDep = Annotated[datetime, Depends(get_now)]
TicketIdPath = Annotated[TicketId, Path(alias="ticketId")]

CONTRACT: dict[str, Route] = {r.operation_id: r for r in ROUTES}
