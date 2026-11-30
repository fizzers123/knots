"""Who may see which entity and ticket (NFR-04, NFR-07).

The rule is injectable: every route asks for ``get_visibility_rule`` and applies the
returned SQL filters in the database, before any limit, so a hidden row can never
take a result slot or leak through a count. VS-011 replaces the default rule with full
authorization by overriding the dependency.
"""

from typing import Protocol

from sqlalchemy import ColumnElement, String, cast, false, func, or_

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification
from vibesoar_db.models import Entity, Ticket
from vibesoar_policy.classification import (
    clearance,
    readable_entity_grants,
    readable_grants,
)

DEFAULT_ENTITY_CLASSIFICATION = Classification.INTERNAL.value
CLASSIFICATION_RANK: dict[Classification, int] = {
    Classification.INTERNAL: 1,
    Classification.CONFIDENTIAL: 2,
    Classification.CID: 3,
}
"""Same order as the ``classification_rank`` database function (migration 0002)."""


class VisibilityRule(Protocol):
    """SQL filters that keep only the rows ``principal`` may see."""

    def tickets(self, principal: Principal) -> ColumnElement[bool]: ...

    def entities(self, principal: Principal) -> ColumnElement[bool]: ...


def entity_classification() -> ColumnElement[str]:
    """An entity's classification: ``attributes.classification``, ``internal`` if absent."""
    return func.coalesce(
        func.jsonb_extract_path_text(Entity.attributes, "classification"),
        DEFAULT_ENTITY_CLASSIFICATION,
    )


def ticket_grants(principal: Principal) -> frozenset[str]:
    """Ticket IDs readable by grant (``ticket:<id>`` or ``reveal:ticket:<id>``), as
    ``vibesoar_policy.readable_grants`` decides."""
    return readable_grants(principal)


def entity_grants(principal: Principal) -> frozenset[str]:
    """Grants that name an entity id, for example ``share:srv-finance-payroll``."""
    return readable_entity_grants(principal)


class ClassificationVisibility:
    """Default rule: classification up to the principal's clearance, or a grant.

    Clearance comes from ``vibesoar_policy.clearance``: a subject without a business role
    (a pure ``platform_admin``) is held at ``internal`` whatever the identity provider says.

    An unknown classification value ranks as NULL in the database, so it is hidden from
    everyone without a grant (deny by default).
    """

    def tickets(self, principal: Principal) -> ColumnElement[bool]:
        allowed = CLASSIFICATION_RANK[clearance(principal)]
        rank = func.classification_rank(cast(Ticket.classification, String))
        granted = ticket_grants(principal)
        return or_(rank <= allowed, Ticket.id.in_(granted) if granted else false())

    def entities(self, principal: Principal) -> ColumnElement[bool]:
        allowed = CLASSIFICATION_RANK[clearance(principal)]
        rank = func.classification_rank(entity_classification())
        granted = entity_grants(principal)
        return or_(rank <= allowed, Entity.id.in_(granted) if granted else false())


def get_visibility_rule() -> VisibilityRule:
    """FastAPI dependency. Override it in ``app.dependency_overrides`` to change the rule."""
    return ClassificationVisibility()
