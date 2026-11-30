"""Calling connectors safely: timeouts, circuit breaker, validation, redaction (NFR-08, -12)."""

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from vibesoar_connector_sdk.catalog import ActionCatalog, ActionParams, ActionSpec
from vibesoar_connector_sdk.circuit import CircuitBreaker
from vibesoar_connector_sdk.connector import Connector
from vibesoar_connector_sdk.errors import (
    CircuitOpenError,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    DuplicateRegistrationError,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
    RetryableConnectorError,
    UnknownConnectorError,
)
from vibesoar_connector_sdk.models import (
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.secrets import SecretRedactor
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ConnectorState, ContextSectionKind, ContextStatus
from vibesoar_contracts.platform import ConnectorStatus

T = TypeVar("T")
M = TypeVar("M", bound=BaseModel)

DEFAULT_CALL_TIMEOUT_SECONDS = 10.0
"""For describe, health, fetch and query. Actions use ``ActionSpec.timeout_seconds``."""
MAX_HEALTH_MESSAGE_CHARS = 300

BreakerFactory = Callable[[], CircuitBreaker]
Now = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _validation_summary(error: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in item['loc']) or '<root>'}: {item['msg']}"
        for item in error.errors(include_input=False, include_url=False)
    )[:300]


class ConnectorRunner:
    """Wraps one connector. Every call goes through ``_call``.

    Errors leaving the runner are SDK errors with a redacted message and no exception
    chain, so a traceback can never print a credential either.
    """

    def __init__(
        self,
        connector: Connector,
        description: ConnectorDescription,
        *,
        breaker: CircuitBreaker,
        redactor: SecretRedactor,
        call_timeout_seconds: float = DEFAULT_CALL_TIMEOUT_SECONDS,
        now: Now = _utcnow,
    ) -> None:
        self._connector = connector
        self.description = description
        self.breaker = breaker
        self.redactor = redactor
        self._timeout = call_timeout_seconds
        self._now = now
        self._last_health: HealthReport | None = None
        self._rejected: dict[str, int] = {}
        self._last_rejection: str | None = None

    @property
    def connector_id(self) -> str:
        return self.description.id

    async def action_spec(self, action_id: str) -> ActionSpec | None:
        """The action as the connector describes it now. A content connector's active
        version can differ from the one the catalog was built from (CG11: the stricter
        requirement of the planned and the executing version applies)."""
        raw = await self._call("describe", self._connector.describe)
        try:
            description = ConnectorDescription.model_validate(raw)
        except ValidationError as error:
            msg = f"invalid connector description: {_validation_summary(error)}"
            raise InvalidConnectorResponseError(msg) from None
        return next((a for a in description.actions if a.id == action_id), None)

    async def _call(
        self, operation: str, fn: Callable[[], Awaitable[T]], *, limit_seconds: float | None = None
    ) -> T:
        """Every connector failure is mapped to a sanitized ``ConnectorError``. A permanent
        error means the product answered, so the connector itself counts as healthy."""
        if not self.breaker.allow():
            msg = f"{self.connector_id}: circuit open, {operation} not attempted"
            raise CircuitOpenError(msg)
        try:
            seconds = limit_seconds if limit_seconds is not None else self._timeout
            async with asyncio.timeout(seconds):
                result = await fn()
        except PermanentConnectorError as error:
            self.breaker.record_success()
            raise self._sanitize(operation, error) from None
        except Exception as error:
            sanitized = self._sanitize(operation, error)
            self.breaker.record_failure(str(sanitized))
            raise sanitized from None
        self.breaker.record_success()
        return result

    def _sanitize(self, operation: str, error: Exception) -> ConnectorError:
        """Unknown exception types may carry URLs, headers or payloads: they are named by
        their type only."""
        prefix = f"{self.connector_id}: {operation}"
        text = self.redactor.redact_text(str(error))[:300]
        if isinstance(error, TimeoutError | ConnectorTimeoutError):
            return ConnectorTimeoutError(f"{prefix} timed out")
        if isinstance(error, RateLimitedError):
            return RateLimitedError(
                f"{prefix} rate limited: {text}", retry_after_seconds=error.retry_after_seconds
            )
        if isinstance(error, InvalidConnectorResponseError):
            return InvalidConnectorResponseError(f"{prefix} invalid response: {text}")
        if isinstance(error, PermanentConnectorError):
            return PermanentConnectorError(f"{prefix} refused: {text}")
        if isinstance(error, RetryableConnectorError):
            return ConnectorUnavailableError(f"{prefix} failed: {text}")
        return ConnectorUnavailableError(f"{prefix} failed: {type(error).__name__}")

    def _validated(self, model: type[M], value: object, operation: str) -> M:
        try:
            return model.model_validate(value)
        except ValidationError as error:
            self.breaker.record_failure(f"{operation}: invalid response")
            msg = f"{self.connector_id}: {operation} invalid response: {_validation_summary(error)}"
            raise InvalidConnectorResponseError(msg) from None

    def _validated_list(self, model: type[M], value: object, operation: str) -> list[M]:
        """Per item: one malformed item is rejected and counted, the others go on. The
        product answered, so a rejection neither trips the breaker nor fails the call;
        otherwise one poison item would block every poll until it leaves the lookback."""
        if not isinstance(value, list):
            self.breaker.record_failure(f"{operation}: invalid response")
            msg = f"{self.connector_id}: {operation} invalid response: expected a list"
            raise InvalidConnectorResponseError(msg)
        items: list[M] = []
        for item in value:
            try:
                items.append(model.model_validate(item))
            except ValidationError as error:
                self._rejected[operation] = self._rejected.get(operation, 0) + 1
                self._last_rejection = self.redactor.redact_text(
                    f"{self.connector_id}: {operation} item rejected: {_validation_summary(error)}"
                )[:300]
        return items

    def rejected_count(self, operation: str) -> int:
        """Items of ``operation`` rejected by validation since the runner was created."""
        return self._rejected.get(operation, 0)

    @property
    def last_rejection(self) -> str | None:
        """Redacted summary of the latest rejected item, without its values."""
        return self._last_rejection

    async def health(self) -> HealthReport:
        """Never raises: failures are reported as ``down`` or ``circuit_open``. A ``down``
        report carries the sanitized error: the service, the operation and the status (an
        HTTP connector's error carries no product text, LR-11)."""
        try:
            raw = await self._call("health", self._connector.health)
            report = self._validated(HealthReport, raw, "health")
        except CircuitOpenError:
            report = HealthReport(state=ConnectorState.CIRCUIT_OPEN, message="circuit open")
        except ConnectorError as error:
            report = HealthReport(
                state=ConnectorState.DOWN, message=self._health_message(str(error))
            )
        if report.message is not None:
            report = HealthReport(state=report.state, message=self._health_message(report.message))
        self._last_health = report
        return report

    def _health_message(self, message: str) -> str:
        """Every health message, the product's own included: redacted, one line, bounded."""
        flat = " ".join(self.redactor.redact_text(message).split())
        return self.redactor.redact_text(flat[:MAX_HEALTH_MESSAGE_CHARS])

    def status(self) -> ConnectorStatus:
        health = self._last_health
        return self.breaker.status(
            connector_id=self.connector_id,
            product=self.description.product,
            capabilities=list(self.description.capabilities),
            health=health.state if health is not None else None,
            health_message=health.message if health is not None else None,
            now=self._now(),
        )

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        raw = await self._call("fetch_events", lambda: self._connector.fetch_events(since))
        return self._validated_list(ConnectorEvent, raw, "fetch_events")

    async def fetch_inventory(self) -> list[InventoryItem]:
        raw = await self._call("fetch_inventory", self._connector.fetch_inventory)
        return self._validated_list(InventoryItem, raw, "fetch_inventory")

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        raw = await self._call("query", lambda: self._connector.query(kind, dict(params)))
        result = self._validated(QueryResult, raw, "query")
        return QueryResult(
            kind=result.kind,
            items=[self.redactor.redact_object(item) for item in result.items],
            truncated=result.truncated,
        )

    async def execute(
        self, spec: ActionSpec, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        """Run an action. The result is validated and redacted before it is returned."""
        if spec.connector_id != self.connector_id:
            msg = f"action {spec.id} belongs to {spec.connector_id}, not {self.connector_id}"
            raise UnknownConnectorError(msg)
        raw = await self._call(
            f"execute {spec.id}",
            lambda: self._connector.execute(
                spec.id, params, dry_run=dry_run, idempotency_key=idempotency_key
            ),
            limit_seconds=spec.timeout_seconds,
        )
        result = self._validated(ExecutionResult, raw, f"execute {spec.id}")
        if result.dry_run != dry_run:
            msg = f"{self.connector_id}: execute {spec.id} answered dry_run={result.dry_run}"
            raise InvalidConnectorResponseError(msg)
        return ExecutionResult(
            dry_run=result.dry_run,
            targets=result.targets,
            message=self.redactor.redact_text(result.message) if result.message else None,
            data=self.redactor.redact_object(result.data),
        )


class ConnectorRegistry:
    """All connectors of one process, their runners and the combined action catalog."""

    def __init__(
        self,
        *,
        redactor: SecretRedactor | None = None,
        breaker_factory: BreakerFactory = CircuitBreaker,
        call_timeout_seconds: float = DEFAULT_CALL_TIMEOUT_SECONDS,
        now: Now = _utcnow,
    ) -> None:
        self.redactor = redactor if redactor is not None else SecretRedactor()
        self.catalog = ActionCatalog()
        self._runners: dict[str, ConnectorRunner] = {}
        self._breaker_factory = breaker_factory
        self._timeout = call_timeout_seconds
        self._now = now

    async def register(self, connector: Connector) -> ConnectorRunner:
        """Describe the connector, validate the description and add its actions."""
        try:
            async with asyncio.timeout(self._timeout):
                raw = await connector.describe()
            description = ConnectorDescription.model_validate(raw)
        except ValidationError as error:
            msg = f"invalid connector description: {_validation_summary(error)}"
            raise InvalidConnectorResponseError(msg) from None
        if description.id in self._runners:
            msg = f"connector {description.id} is already registered"
            raise DuplicateRegistrationError(msg)
        for spec in description.actions:
            if spec.connector_id != description.id:
                msg = f"action {spec.id} names connector {spec.connector_id}, not {description.id}"
                raise InvalidConnectorResponseError(msg)
            if spec.id in self.catalog:
                msg = f"action {spec.id} is already registered"
                raise DuplicateRegistrationError(msg)
        for spec in description.actions:
            self.catalog.register(spec)
        runner = ConnectorRunner(
            connector,
            description,
            breaker=self._breaker_factory(),
            redactor=self.redactor,
            call_timeout_seconds=self._timeout,
            now=self._now,
        )
        self._runners[description.id] = runner
        return runner

    def runner(self, connector_id: str) -> ConnectorRunner:
        try:
            return self._runners[connector_id]
        except KeyError:
            msg = f"connector {connector_id!r} is not registered"
            raise UnknownConnectorError(msg) from None

    def runner_for_action(self, action_id: str) -> tuple[ActionSpec, ConnectorRunner]:
        spec = self.catalog.get(action_id)
        return spec, self.runner(spec.connector_id)

    def runners(self) -> list[ConnectorRunner]:
        return [self._runners[key] for key in sorted(self._runners)]

    def statuses(self) -> list[ConnectorStatus]:
        """For ``GET /connectors`` and the UI, sorted by connector id."""
        return [runner.status() for runner in self.runners()]


SectionFetch = Callable[[ConnectorRunner], Awaitable[Mapping[str, JsonValue]]]


async def fetch_context_section(
    kind: ContextSectionKind, runner: ConnectorRunner, fetch: SectionFetch, *, now: Now = _utcnow
) -> ContextSection:
    """Fill one context section from one connector (NFR-12).

    A connector failure yields a ``degraded`` section with a redacted message instead of
    an exception, so the other sections of the ticket are unaffected.
    """
    try:
        data = await fetch(runner)
    except Exception as error:
        message = (
            str(error)
            if isinstance(error, ConnectorError)
            else f"{runner.connector_id}: section fetch failed: {type(error).__name__}"
        )
        return ContextSection(
            kind=kind,
            status=ContextStatus.DEGRADED,
            source=runner.connector_id,
            fetched_at=now(),
            message=runner.redactor.redact_text(message)[:500],
        )
    return ContextSection(
        kind=kind,
        status=ContextStatus.OK,
        source=runner.connector_id,
        fetched_at=now(),
        data=runner.redactor.redact_object(data),
    )
