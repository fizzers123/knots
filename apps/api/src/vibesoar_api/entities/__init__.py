"""Entity graph (VS-015): upsert with identity resolution, neighbourhood, provenance, search.

Connectors and the enrichment pipeline write through ``upsert_entity`` and
``upsert_edge``; the API reads through ``router``. See ``README.md``.
"""

from vibesoar_api.entities.api import router
from vibesoar_api.entities.observations import EdgeObservation, EntityObservation
from vibesoar_api.entities.service import (
    EdgeUpsertResult,
    EntityUpsertResult,
    IdentityConflictError,
    UnknownEntityError,
    resolve_entity_id,
    upsert_edge,
    upsert_entity,
)
from vibesoar_api.entities.visibility import (
    ClassificationVisibility,
    VisibilityRule,
    get_visibility_rule,
)

__all__ = [
    "ClassificationVisibility",
    "EdgeObservation",
    "EdgeUpsertResult",
    "EntityObservation",
    "EntityUpsertResult",
    "IdentityConflictError",
    "UnknownEntityError",
    "VisibilityRule",
    "get_visibility_rule",
    "resolve_entity_id",
    "router",
    "upsert_edge",
    "upsert_entity",
]
