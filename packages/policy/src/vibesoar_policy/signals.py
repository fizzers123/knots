"""Signals and source statistics (ADR 0013, KN-013).

- A signal linked to a ticket is read by whoever reads that ticket (not in the requester
  view: ``employee`` has no ``signal.read``), capped by the higher of the ticket's and the
  signal's classification. Build its resource with :func:`signal_resource`.
- Unlinked signals are read by the detection teams only: a role with a global
  ``signal.read`` rule (analysts, incident responders, SOC leads) **and** membership in an
  assignment group whose capability is ``detection`` or ``ueba``; a SOC lead reads them
  without such a group. The caller passes the capabilities of the subject's groups (an
  attribute from the directory, ``AssignmentGroup.capability``). The API then sets
  ``vibesoar.unlinked_signals`` for the transaction
  (``vibesoar_db.rls.allow_unlinked_signals``) only if :func:`may_read_unlinked_signals`.
- ``platform_admin`` reads no signal at all; it sees counts and health only, through
  ``source_stats.read`` and the database function ``signal_stats()``.
"""

from collections.abc import Mapping
from dataclasses import replace

from vibesoar_contracts.enums import Capability, Classification, Role
from vibesoar_policy.classification import rank
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Resource, ResourceKind, Subject


def signal_resource(
    signal_id: str, classification: Classification, ticket: Resource | None
) -> Resource:
    """The resource of one signal; ``ticket`` is its linked ticket's resource, if any."""
    if ticket is None:
        return Resource(kind=ResourceKind.SIGNAL, id=signal_id, classification=classification)
    ticket_id = ticket.ticket_id or ticket.id
    highest = max(classification, ticket.classification, key=rank)
    return replace(
        ticket, kind=ResourceKind.SIGNAL, id=signal_id, ticket_id=ticket_id, classification=highest
    )


UNLINKED_CAPABILITIES = frozenset({Capability.DETECTION, Capability.UEBA})
"""Teams that triage signals before they join a work item."""


def may_read_unlinked_signals(
    subject: Subject, group_capabilities: Mapping[str, Capability]
) -> bool:
    """Whether the API may set ``vibesoar.unlinked_signals`` for ``subject``.

    ``group_capabilities``: the capability of each of the subject's assignment groups
    (unknown groups count as none). Classification still caps each signal in the
    database."""
    if not can(subject, Action.SIGNAL_READ, Resource(kind=ResourceKind.SIGNAL)):
        return False
    if Role.SOC_LEAD in subject.roles:
        return True
    return any(group_capabilities.get(g) in UNLINKED_CAPABILITIES for g in subject.group_ids)


def may_read_source_stats(subject: Subject) -> bool:
    return bool(can(subject, Action.SOURCE_STATS_READ, Resource(kind=ResourceKind.SOURCE_STATS)))
