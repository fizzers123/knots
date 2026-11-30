"""The authenticated caller. VS-010 sets ``request.state.principal``; tests override."""

from dataclasses import dataclass, field
from datetime import datetime

from fastapi import Request

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import Classification, ErrorCode, Role


@dataclass(frozen=True)
class Principal:
    user_id: str
    display_name: str
    roles: frozenset[Role]
    """The roles the caller works in **now**: their active roles that the identity
    provider still lists for them (LV-040 R6), never merely eligible ones. Every
    authorization path reads this field."""
    group_ids: frozenset[str] = field(default_factory=frozenset)
    session_id: str = ""
    step_up_at: datetime | None = None
    max_classification: Classification = Classification.INTERNAL
    grants: frozenset[str] = field(default_factory=frozenset)
    """Explicit need-to-know grants, for example ``ticket:SEC-INC-47702`` (VS-011)."""


def get_principal(request: Request) -> Principal:
    """FastAPI dependency. 401 when no authenticated principal is attached."""
    principal = getattr(request.state, "principal", None)
    if not isinstance(principal, Principal):
        raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Authentication required")
    return principal
