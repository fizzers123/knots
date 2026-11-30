"""Authorization for API modules: guards, row level security and CID-safe serializers.

The rules live in ``vibesoar_policy`` (pure functions). This package applies them to the
request: ``authorize()`` raises ``ApiError``, ``get_authorized_session`` sets the row
level security settings for the transaction, and the serializers mask CID (NFR-07).
There is no router: feature modules import from here.
"""

from vibesoar_api.authz.guard import authorize
from vibesoar_api.authz.resources import (
    access_session_resource,
    action_run_resource,
    ticket_resource,
)
from vibesoar_api.authz.rls import (
    apply_row_security,
    apply_system_row_security,
    authorize_reclassification,
    get_authorized_session,
    row_security_settings,
)
from vibesoar_api.authz.serializers import serialize_activity, serialize_ticket

__all__ = [
    "access_session_resource",
    "action_run_resource",
    "apply_row_security",
    "apply_system_row_security",
    "authorize",
    "authorize_reclassification",
    "get_authorized_session",
    "row_security_settings",
    "serialize_activity",
    "serialize_ticket",
    "ticket_resource",
]
