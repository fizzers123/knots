"""HR need-to-know (NFR-07): who may read the restricted ``uebaHr`` envelope.

The rule lives in ``vibesoar_policy.need_to_know`` so that every reader of entity
attributes (the API's entity routes, enrichment, exports) applies the same one. This
module re-exports it for the worker. Which roles may read an envelope is a table of the
active ``PolicySet`` (``vibesoar_policy.active_policy().roles_with_need_to_know``), read by
``may_read``; it is not re-exported (CF-012).
"""

from vibesoar_policy.need_to_know import (
    HR_GRANT,
    NEED_TO_KNOW_PREFIX,
    is_restricted_envelope,
    masked,
    may_read,
    redact_attributes,
)

__all__ = [
    "HR_GRANT",
    "NEED_TO_KNOW_PREFIX",
    "is_restricted_envelope",
    "masked",
    "may_read",
    "redact_attributes",
]
