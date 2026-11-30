"""What the compliance functions know about one ticket. Built by the API from the database.

Plain, already-authorized values: the API puts in only what the caller may see.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.breaches import BreachAssessmentContent, Jurisdiction
from vibesoar_contracts.entities import Edge, Entity
from vibesoar_contracts.enums import ActionRunStatus, Classification, Priority, TicketType


@dataclass(frozen=True)
class MeasureFact:
    """An action run of the ticket: what was done (or is planned) and to what."""

    action_id: str
    status: ActionRunStatus
    targets: Sequence[str] = ()
    finished_at: datetime | None = None


@dataclass(frozen=True)
class BreachFacts:
    """What a ``data_breach`` ticket's assessment says (ADR 0028 PD2), for the signals of
    the privacy regimes (``signals.breach_signals``). Built by the breach module (AN-013)
    from the current assessment revision; ``None`` on every other ticket.

    ``sensitive_categories``: the data categories the active ``privacy`` version marks as
    sensitive (FADP Art. 5 let. c, GDPR Art. 9 and 10). They only add to the categories
    code always counts as sensitive (``signals.ALWAYS_SENSITIVE``).
    """

    controller_id: str
    controller_jurisdiction: Jurisdiction
    assessment: BreachAssessmentContent | None = None
    """The current revision, or ``None`` before the first one is saved."""
    revision: int | None = None
    sensitive_categories: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TicketFacts:
    ticket_id: str
    ticket_type: TicketType
    state: str
    priority: Priority
    classification: Classification
    title: str
    created_at: datetime
    cid_fields: Sequence[str] = ()
    discovered_at: datetime | None = None
    entities: Sequence[Entity] = ()
    edges: Sequence[Edge] = ()
    context: Mapping[str, Mapping[str, JsonValue]] = field(default_factory=dict)
    """Context section data by kind (``endpoint``, ``network``, ...)."""
    measures: Sequence[MeasureFact] = ()
    breach: BreachFacts | None = None
    """The breach assessment of a ``data_breach`` ticket (AN-011, AN-013)."""

    @property
    def discovered(self) -> datetime:
        """Awareness time for the clocks. Without ``discovered_at`` the ticket's creation."""
        return self.discovered_at if self.discovered_at is not None else self.created_at

    def entity(self, entity_id: str) -> Entity | None:
        for entity in self.entities:
            if entity.id == entity_id:
                return entity
        return None
