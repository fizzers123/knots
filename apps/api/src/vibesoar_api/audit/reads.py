"""Read-access audit for other API modules (NFR-06).

Await these in the request's session after the data was read and before returning it.
They commit the session, so the response never leaves without its committed audit
record (VS-012 review M2)::

    from vibesoar_api.audit import SensitiveResource, record_read, record_ticket_read

    await record_ticket_read(session, principal, ticket.id, ticket.classification, request=request)
    await record_read(session, principal, SensitiveResource.ACCESS_SESSION, sid, request=request)
    return ticket

Pass ``commit=False`` only to batch several reads; the caller must then
``await session.commit()`` itself before returning. Never pass the data that was read,
secrets or CID values in ``details``.
"""

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.chain import Outcome
from vibesoar_audit.reads import SensitiveResource, is_sensitive_ticket, read_event
from vibesoar_contracts.enums import Classification


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


async def record_read(
    session: AsyncSession,
    principal: Principal | None,
    resource_type: SensitiveResource,
    resource_id: str,
    *,
    request: Request | None = None,
    verb: str = "read",
    outcome: Outcome = Outcome.SUCCESS,
    details: dict[str, JsonValue] | None = None,
    commit: bool = True,
) -> None:
    """Queue one audited read and commit. It becomes an audit record, never an activity."""
    session.add(
        read_event(
            resource_type=resource_type,
            resource_id=resource_id,
            actor_id=principal.user_id if principal is not None else None,
            verb=verb,
            outcome=outcome,
            source_ip=client_ip(request),
            details=details,
        )
    )
    if commit:
        await session.commit()


async def record_ticket_read(
    session: AsyncSession,
    principal: Principal | None,
    ticket_id: str,
    classification: Classification,
    *,
    request: Request | None = None,
    outcome: Outcome = Outcome.SUCCESS,
    commit: bool = True,
) -> bool:
    """Audit a ticket read if the ticket is classified ``cid``. Returns whether it did."""
    if not is_sensitive_ticket(classification):
        return False
    await record_read(
        session,
        principal,
        SensitiveResource.TICKET,
        ticket_id,
        request=request,
        outcome=outcome,
        details={"classification": classification.value},
        commit=commit,
    )
    return True
