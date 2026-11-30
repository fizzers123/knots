"""Why the broker refused a call: a closed catalog of codes (ADR 0018 CG1 to CG14).

Every refusal names the connector, the request name and the code, never a rendered
path, a query string, a header value, a body, a secret reference or a response value.
"""

from enum import StrEnum

from vibesoar_connector_sdk.errors import (
    InvalidConnectorResponseError,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.http import EGRESS_DENIED


class BrokerRefusal(StrEnum):
    """The closed catalog of broker refusals. The value is the code that reaches errors,
    logs and run records."""

    EGRESS_DENIED = EGRESS_DENIED
    """CG2: the base URL, the token URL or a resolved address is not allowed."""
    INSTANCE_STOPPED = "instance_stopped"
    """K18: the instance is stopped (emergency stop); nothing is called."""
    SECRET_UNAVAILABLE = "secret_unavailable"  # noqa: S105 - a refusal code
    """CG1: the definition's slot is not mapped, or the provider has no such reference."""
    UNKNOWN_REQUEST = "unknown_request"
    """The request is not declared, or a script asked for a request outside its ``uses``."""
    NOT_OFFERED = "not_offered"
    """The definition does not offer this operation, action or query."""
    DEFINITION_UNSUPPORTED = "definition_unsupported"
    """The definition names something this broker does not serve (an unknown or tier-0
    kind, a list read without an envelope, a script outside the sandbox)."""
    PATH_REFUSED = "path_refused"
    """CG3: a rendered path leaves the block's base path or carries ``..``, ``//``, ``\\``,
    ``%2e``, ``%2f``, ``%5c``, ``%25``, ``@``, a scheme, a query, a fragment or a control
    character."""
    HEADER_REFUSED = "header_refused"
    """CG4: a header outside the allowlist, or a value with a control character."""
    INPUT_REFUSED = "input_refused"
    """CG4: a placeholder without a value of the right type, a filter that does not apply,
    or a script param that is not declared or fails its type or pattern."""
    PARAMS_REFUSED = "params_refused"
    """CG10: params that are not the kind's validated params model."""
    WRITE_IN_READ_MODE = "write_in_read_mode"
    """CG7: a write in a dry run, a preview, a read (health, fetch, query) or a shadow."""
    READ_NOT_PROVEN = "read_not_proven"
    """CG7: a non-``GET`` read or a native dry run without the purity proof."""
    WRITE_BUDGET_EXCEEDED = "write_budget_exceeded"
    """CG12: more writes than ``len(targets) x writesPerTarget`` in one run."""
    TESTING_DRY_RUN_ONLY = "testing_dry_run_only"
    """CG14: a write in a run marked ``testing`` (canaries, scenario runs)."""
    NEXT_LINK_REFUSED = "next_link_refused"
    """CG3: a next link to another origin, another path or with a key outside ``keep``."""
    TOO_MANY_PAGES = "too_many_pages"
    """CG5: more pages than the definition's ``maxPages``."""
    ENVELOPE_INVALID = "envelope_invalid"
    """CG8: the answer is not the declared envelope."""
    RECORD_INVALID = "record_invalid"
    """CG8: a record does not map to the SDK model or the query kind's result model."""


RESPONSE_REFUSALS = frozenset(
    {
        BrokerRefusal.NEXT_LINK_REFUSED,
        BrokerRefusal.TOO_MANY_PAGES,
        BrokerRefusal.ENVELOPE_INVALID,
        BrokerRefusal.RECORD_INVALID,
    }
)


class BrokerRefusedError(PermanentConnectorError):
    """The broker refused to send a request. Permanent: retrying will not help, and the
    product was not asked, so the connector's breaker is not touched."""

    def __init__(self, connector_id: str, request: str | None, code: BrokerRefusal) -> None:
        where = f"{connector_id}: {request}" if request else connector_id
        super().__init__(f"{where}: {code.value}")
        self.connector_id = connector_id
        self.request = request
        self.code = code


class BrokerResponseError(InvalidConnectorResponseError):
    """The product's answer broke the definition's contract (envelope, next link, pages,
    record). The message names the field, never its value."""

    def __init__(
        self,
        connector_id: str,
        request: str,
        code: BrokerRefusal,
        detail: str | None = None,
    ) -> None:
        tail = f" ({detail})" if detail else ""
        super().__init__(f"{connector_id}: {request}: invalid response: {code.value}{tail}")
        self.connector_id = connector_id
        self.request = request
        self.code = code


__all__ = [
    "RESPONSE_REFUSALS",
    "BrokerRefusal",
    "BrokerRefusedError",
    "BrokerResponseError",
]
