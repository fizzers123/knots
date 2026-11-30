"""Turn a policy decision into an API answer."""

from vibesoar_api.config_runtime.core.context import shadow_decide
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode
from vibesoar_policy import Action, Context, Decision, Reason, Resource, can

HIDDEN_REASONS = frozenset({Reason.CLASSIFICATION, Reason.OUT_OF_SCOPE, Reason.NO_RULE})
"""With ``hide_existence``, these answer 404 so a denied caller cannot probe for tickets."""

READ_ACTIONS = frozenset({Action.TICKET_READ, Action.CID_REVEAL, Action.PLATFORM_READ})
"""Reads hide existence by default."""


def authorize(
    principal: Principal,
    action: Action,
    resource: Resource,
    context: Context | None = None,
    *,
    hide_existence: bool | None = None,
) -> Decision:
    """Return the allowing decision, or raise ``ApiError`` 403 (or 404, see above).

    ``hide_existence`` defaults to true for reads and false for everything else. The
    reason code is safe to return: it never contains data of the resource. In shadow
    evaluation (CF-021) the candidate in TEST decides too; its answer is dropped.
    """
    decision = can(principal, action, resource, context)
    shadow_decide(principal, action, resource, context, decision)
    if decision:
        return decision
    hide = action in READ_ACTIONS if hide_existence is None else hide_existence
    if hide and decision.reason in HIDDEN_REASONS:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found")
    raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
