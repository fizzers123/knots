"""Build policy resources from contract models, so every module describes them alike.

Segregation of duties depends on who requested and who created a subject, so these are
keyword-only and required. The ticket API must store ``requester_id`` as the caller
unless a delegation was approved; a caller-chosen requester would let an approver file a
request "for" a colleague and approve it alone.
"""

from vibesoar_contracts.access import AccessSession
from vibesoar_contracts.actions import ActionDefinition, ActionRun
from vibesoar_contracts.tickets import Ticket
from vibesoar_policy import Resource, ResourceKind, TicketScope


def ticket_resource(
    ticket: Ticket,
    *,
    created_by: str | None,
    data_owner_id: str | None = None,
    provenance_links: tuple[TicketScope, ...] = (),
) -> Resource:
    """``created_by`` is who filed the ticket, ``None`` for KNOTS itself.
    ``data_owner_id`` is the business owner, for example from the provenance record.
    ``provenance_links``: who works the tickets that reference an entity this (request)
    ticket created (``vibesoar_api.tickets.service.provenance_links``)."""
    return Resource(
        kind=ResourceKind.TICKET,
        id=ticket.id,
        ticket_id=ticket.id,
        ticket_type=ticket.type,
        state=ticket.state,
        classification=ticket.classification,
        assignment_group_id=ticket.assignment_group_id,
        assignee_id=ticket.assignee_id,
        requester_id=ticket.requester_id,
        creator_id=created_by,
        data_owner_id=data_owner_id,
        provenance_links=provenance_links,
    )


def action_run_resource(run: ActionRun, definition: ActionDefinition, ticket: Ticket) -> Resource:
    """An action run carries the risk of its action and the scope of its ticket.

    The contract has no ``destructive`` flag yet; actions with a dry-run preview are the
    ones that change targets (NFR-16), so ``supportsDryRun`` stands in for it.
    """
    return Resource(
        kind=ResourceKind.ACTION_RUN,
        id=run.id,
        ticket_id=ticket.id,
        ticket_type=ticket.type,
        state=run.status.value,
        classification=ticket.classification,
        assignment_group_id=ticket.assignment_group_id,
        assignee_id=ticket.assignee_id,
        requester_id=run.requested_by,
        creator_id=run.requested_by,
        risk_class=definition.risk_class,
        destructive=definition.supports_dry_run,
        target_count=len(run.targets),
        blast_radius_limit=definition.blast_radius_limit,
    )


def access_session_resource(
    session: AccessSession, ticket: Ticket, *, requested_by: str
) -> Resource:
    return Resource(
        kind=ResourceKind.ACCESS_SESSION,
        id=session.id,
        ticket_id=ticket.id,
        ticket_type=ticket.type,
        state=session.status.value,
        classification=ticket.classification,
        assignment_group_id=ticket.assignment_group_id,
        assignee_id=ticket.assignee_id,
        requester_id=requested_by,
        creator_id=requested_by,
    )
