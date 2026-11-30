"""Errors raised by connectors and by the SDK.

Connectors raise the two families below. Anything else a connector raises counts as a
transient failure. Messages must never contain credentials; the runner redacts them
anyway (NFR-08).
"""


class ConnectorError(Exception):
    """Base class of everything a connector call can raise."""


class RetryableConnectorError(ConnectorError):
    """A transient failure: the call may succeed later. Counts against the circuit breaker."""


class ConnectorUnavailableError(RetryableConnectorError):
    """The product did not answer, answered 5xx, or raised an unexpected exception."""


class ConnectorTimeoutError(RetryableConnectorError):
    """The call did not finish within its timeout."""


class RateLimitedError(RetryableConnectorError):
    """The product asked us to slow down."""

    def __init__(self, message: str, *, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class CircuitOpenError(RetryableConnectorError):
    """The circuit breaker of the connector is open; the call was not attempted."""


class PermanentConnectorError(ConnectorError):
    """The product refused the request (for example 4xx). Retrying will not help.

    It does not count against the circuit breaker: the connector itself is healthy.
    """


class InvalidConnectorResponseError(PermanentConnectorError):
    """The connector returned data that does not match the SDK models."""


class SdkError(Exception):
    """Errors raised by the SDK itself before any connector is called."""


class UnknownActionError(SdkError, LookupError):
    pass


class UnknownConnectorError(SdkError, LookupError):
    pass


class DuplicateRegistrationError(SdkError, ValueError):
    pass


class InvalidParamsError(SdkError, ValueError):
    """The parameters do not match the params model of the action.

    ``errors`` holds location and message only, never the rejected input values.
    """

    def __init__(self, action_id: str, errors: list[str]) -> None:
        super().__init__(f"invalid parameters for {action_id}: {'; '.join(errors)}")
        self.action_id = action_id
        self.errors = errors


class DryRunNotSupportedError(SdkError, ValueError):
    pass


class SecretNotFoundError(SdkError, LookupError):
    """The reference is not known to the secrets provider. Carries the reference only."""
