"""The requester view of a work item (ADR 0012, KN-011, KN-015).

A subject who may read a ticket only through ``employee`` (they raised it or are named on
it) sees the requester view: the fields of their own item, the activity entries with the
visibility ``requester`` and the state changes, nothing internal. Everybody whose read
comes from a business role or an explicit grant sees the full view. CID masking is the
same in both views: ``cid.reveal`` decides, and ``employee`` never has it.
"""

from enum import StrEnum

from vibesoar_contracts.enums import ActivityVisibility
from vibesoar_policy.classification import PORTAL_ROLES
from vibesoar_policy.engine import can, restrict
from vibesoar_policy.model import Action, Resource, Subject


class TicketView(StrEnum):
    FULL = "full"
    REQUESTER = "requester"


def ticket_view(subject: Subject, resource: Resource) -> TicketView | None:
    """How ``subject`` sees the ticket, or ``None`` if they may not read it (answer 404)."""
    if can(restrict(subject, subject.roles - PORTAL_ROLES), Action.TICKET_READ, resource):
        return TicketView.FULL
    if can(subject, Action.TICKET_READ, resource):
        return TicketView.REQUESTER
    return None


def activity_visible(
    view: TicketView, visibility: ActivityVisibility, *, state_change: bool
) -> bool:
    """Whether an activity entry belongs in ``view``. Internal notes never reach the
    requester view; state changes of their own item always do."""
    if view is TicketView.FULL:
        return True
    return visibility is ActivityVisibility.REQUESTER or state_change


def comment_visibility(view: TicketView, requested: ActivityVisibility) -> ActivityVisibility:
    """The visibility a new comment gets: a requester's reply is always ``requester``."""
    if view is TicketView.REQUESTER:
        return ActivityVisibility.REQUESTER
    return requested
