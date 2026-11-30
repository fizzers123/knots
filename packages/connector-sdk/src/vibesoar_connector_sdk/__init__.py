"""Connector interface, action catalog, secrets provider and circuit breaker.

See ``packages/connector-sdk/README.md`` for the contract every connector implements.
"""

from vibesoar_connector_sdk.catalog import ActionCatalog, ActionParams, ActionSpec, NoParams
from vibesoar_connector_sdk.circuit import BreakerState, CircuitBreaker
from vibesoar_connector_sdk.connector import Connector
from vibesoar_connector_sdk.errors import (
    CircuitOpenError,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    DryRunNotSupportedError,
    DuplicateRegistrationError,
    InvalidConnectorResponseError,
    InvalidParamsError,
    PermanentConnectorError,
    RateLimitedError,
    RetryableConnectorError,
    SdkError,
    SecretNotFoundError,
    UnknownActionError,
    UnknownConnectorError,
)
from vibesoar_connector_sdk.gate import (
    ApprovalRequirement,
    ApprovalRule,
    RiskClassApprovalRule,
    RunPlan,
    plan_run,
)
from vibesoar_connector_sdk.models import (
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.runner import ConnectorRegistry, ConnectorRunner, fetch_context_section
from vibesoar_connector_sdk.secrets import (
    REDACTED,
    DevFileSecretsProvider,
    SecretRedactor,
    SecretsProvider,
)

__all__ = [
    "REDACTED",
    "ActionCatalog",
    "ActionParams",
    "ActionSpec",
    "ApprovalRequirement",
    "ApprovalRule",
    "BreakerState",
    "CircuitBreaker",
    "CircuitOpenError",
    "Connector",
    "ConnectorDescription",
    "ConnectorError",
    "ConnectorEvent",
    "ConnectorRegistry",
    "ConnectorRunner",
    "ConnectorTimeoutError",
    "ConnectorUnavailableError",
    "DevFileSecretsProvider",
    "DryRunNotSupportedError",
    "DuplicateRegistrationError",
    "ExecutionResult",
    "HealthReport",
    "InvalidConnectorResponseError",
    "InvalidParamsError",
    "InventoryItem",
    "NoParams",
    "PermanentConnectorError",
    "QueryResult",
    "RateLimitedError",
    "RetryableConnectorError",
    "RiskClassApprovalRule",
    "RunPlan",
    "SdkError",
    "SecretNotFoundError",
    "SecretRedactor",
    "SecretsProvider",
    "UnknownActionError",
    "UnknownConnectorError",
    "fetch_context_section",
    "plan_run",
]
