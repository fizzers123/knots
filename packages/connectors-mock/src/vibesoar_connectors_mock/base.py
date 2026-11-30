"""Machinery every mock shares: failure injection, idempotency, events, query and action routes.

A mock is an in-memory stand-in for one product. It implements the SDK ``Connector``
protocol exactly and never opens a network connection.
"""

import asyncio
import copy
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import ClassVar, Protocol

from pydantic import BaseModel, ValidationError

from vibesoar_connector_sdk import (
    ActionParams,
    ActionSpec,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    NoParams,
    PermanentConnectorError,
    QueryResult,
    RateLimitedError,
    SecretsProvider,
)
from vibesoar_connector_sdk.kinds import ActionKind
from vibesoar_connector_sdk.kinds import QueryParams as QueryParams
from vibesoar_connectors_mock.rate_limits import RateLimiter
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState, EntityKind, RiskClass
from vibesoar_contracts.ids import entity_kind_of

Payload = dict[str, JsonValue]
Clock = Callable[[], datetime]

OPERATIONS = frozenset({"health", "fetch_events", "fetch_inventory", "query", "execute"})
"""Operations a failure can be injected into. ``describe`` is static and never fails."""
RATE_LIMITED_READS = frozenset({"fetch_events", "fetch_inventory"})
"""The reads a declared rate limit counts by operation (a query counts by its kind)."""

MAX_QUERY_ITEMS = 200


def utcnow() -> datetime:
    return datetime.now(UTC)


def json_list(values: Iterable[str]) -> list[JsonValue]:
    """A sorted list of strings typed as JSON, for payload fields."""
    return list(sorted(values))


def iso(value: datetime) -> str:
    """Timestamps as the products send them: UTC, ``Z`` suffix."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def inventory_item(entity_id: str, display_name: str, attributes: Payload) -> InventoryItem:
    """An inventory item whose kind is taken from the entity id prefix."""
    return InventoryItem(
        entity_id=entity_id,
        kind=EntityKind(entity_kind_of(entity_id)),
        display_name=display_name,
        attributes=copy.deepcopy(attributes),
    )


class FailureMode(StrEnum):
    TIMEOUT = "timeout"
    """The product hangs for ``hang_seconds``, then the call raises a timeout."""
    SERVER_ERROR = "server_error"
    """HTTP 500."""
    RATE_LIMIT = "rate_limit"
    """HTTP 429 with ``Retry-After``."""
    UNREACHABLE = "unreachable"
    """Connection refused: the product is switched off."""


@dataclass
class FailureInjection:
    """One injected failure. ``times=None`` fails until cleared."""

    mode: FailureMode
    times: int | None = None
    operations: frozenset[str] = OPERATIONS
    retry_after_seconds: float | None = 30.0
    """``None``: a 429 without ``Retry-After`` (Graph's Identity Protection sends none)."""
    hang_seconds: float = 60.0

    def __post_init__(self) -> None:
        unknown = self.operations - OPERATIONS
        if unknown or not self.operations:
            msg = f"operations must be a non-empty subset of {sorted(OPERATIONS)}"
            raise ValueError(msg)
        if self.times is not None and self.times < 1:
            msg = "times must be at least 1 or None"
            raise ValueError(msg)
        if self.hang_seconds <= 0 or (
            self.retry_after_seconds is not None and self.retry_after_seconds < 0
        ):
            msg = "hang_seconds must be positive and retry_after_seconds not negative"
            raise ValueError(msg)


def _validation_summary(error: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in item['loc']) or '<root>'}: {item['msg']}"
        for item in error.errors(include_input=False, include_url=False)
    )[:300]


@dataclass(frozen=True)
class ActionOutcome:
    """What an action handler returns. ``targets=None`` means ``params.targets()``."""

    message: str
    data: Payload = field(default_factory=dict)
    targets: list[str] | None = None


class _QueryRoute(Protocol):
    def run(self, raw: Mapping[str, JsonValue]) -> list[Payload]: ...


class _ActionRoute(Protocol):
    @property
    def spec(self) -> ActionSpec: ...

    def run(self, params: ActionParams, dry_run: bool) -> ActionOutcome: ...


@dataclass(frozen=True)
class QueryRoute[P: BaseModel]:
    model: type[P]
    handler: Callable[[P], list[Payload]]

    def run(self, raw: Mapping[str, JsonValue]) -> list[Payload]:
        try:
            params = self.model.model_validate(dict(raw))
        except ValidationError as error:
            msg = f"HTTP 400 Bad Request: {_validation_summary(error)}"
            raise PermanentConnectorError(msg) from None
        return self.handler(params)


@dataclass(frozen=True)
class ActionRoute[P: ActionParams]:
    spec: ActionSpec
    model: type[P]
    handler: Callable[[P, bool], ActionOutcome]

    def __post_init__(self) -> None:
        if self.spec.params_model is not self.model:
            msg = f"{self.spec.id}: params model does not match the spec"
            raise ValueError(msg)

    def run(self, params: ActionParams, dry_run: bool) -> ActionOutcome:
        if not isinstance(params, self.model):
            msg = f"HTTP 400 Bad Request: {self.spec.id} expects {self.model.__name__}"
            raise PermanentConnectorError(msg)
        return self.handler(params, dry_run)


@dataclass(frozen=True)
class _Recorded:
    action_id: str
    params_json: str
    result: ExecutionResult


class MockConnector(ABC):
    """Base class of every product mock. Subclasses add routes in ``__init__``."""

    connector_id: ClassVar[str]
    product: ClassVar[str]
    capabilities: ClassVar[tuple[Capability, ...]]
    operations: list[str]
    """Every call, in order, for tests."""
    _rate_limiter: RateLimiter | None
    """The declared rate limits this mock enforces (NB-094); ``None``: none."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        self._secrets = secrets
        self._now = now
        self._events: list[ConnectorEvent] = []
        self._failure: FailureInjection | None = None
        self._idempotency: dict[str, _Recorded] = {}
        self._queries: dict[str, _QueryRoute] = {}
        self._actions: dict[str, _ActionRoute] = {}
        self.operations = []
        self._rate_limiter = None

    def _spec(
        self,
        action_id: str,
        title: str,
        risk_class: RiskClass,
        params_model: type[ActionParams] = NoParams,
        *,
        supports_dry_run: bool = True,
        blast_radius_limit: int | None = None,
        timeout_seconds: float = 30.0,
        capability: Capability | None = None,
    ) -> ActionSpec:
        return ActionSpec(
            id=action_id,
            connector_id=self.connector_id,
            capability=capability if capability is not None else self.capabilities[0],
            title=title,
            risk_class=risk_class,
            params_model=params_model,
            supports_dry_run=supports_dry_run,
            blast_radius_limit=blast_radius_limit,
            timeout_seconds=timeout_seconds,
        )

    def _kind_spec(
        self, kind: ActionKind, params_model: type[ActionParams] | None = None
    ) -> ActionSpec:
        """Today's spec of an action kind for this connector (its floor and ceilings)."""
        return kind.spec(self.connector_id, params_model=params_model)

    def _add_query[P: BaseModel](
        self, kind: str, model: type[P], handler: Callable[[P], list[Payload]]
    ) -> None:
        self._queries[kind] = QueryRoute(model, handler)

    def _add_action[P: ActionParams](
        self, spec: ActionSpec, model: type[P], handler: Callable[[P, bool], ActionOutcome]
    ) -> None:
        self._actions[spec.id] = ActionRoute(spec, model, handler)

    def emit(
        self,
        event_id: str,
        kind: str,
        occurred_at: datetime,
        entity_ids: list[str],
        payload: Payload,
    ) -> ConnectorEvent:
        """Record an event that ``fetch_events`` will return. IDs are unique per connector."""
        if any(event.id == event_id for event in self._events):
            msg = f"{self.connector_id}: event {event_id} already exists"
            raise ValueError(msg)
        event = ConnectorEvent(
            id=event_id,
            kind=kind,
            occurred_at=occurred_at,
            entity_ids=entity_ids,
            payload=copy.deepcopy(payload),
        )
        self._events.append(event)
        return event

    def _next_event_id(self, prefix: str) -> str:
        return f"{prefix}-{len(self._events) + 1:05d}"

    @staticmethod
    def _not_found(what: str) -> PermanentConnectorError:
        return PermanentConnectorError(f"HTTP 404 Not Found: {what}")

    @abstractmethod
    def _inventory(self) -> list[InventoryItem]: ...

    @abstractmethod
    def _state(self) -> Payload:
        """The mutable product state, for tests that prove dry runs change nothing."""

    def inject_failure(
        self,
        mode: FailureMode,
        *,
        times: int | None = None,
        operations: frozenset[str] | None = None,
        retry_after_seconds: float | None = 30.0,
        hang_seconds: float = 60.0,
    ) -> FailureInjection:
        """Make the next calls fail. ``times=None`` fails until ``clear_failure``."""
        self._failure = FailureInjection(
            mode=mode,
            times=times,
            operations=operations if operations is not None else OPERATIONS,
            retry_after_seconds=retry_after_seconds,
            hang_seconds=hang_seconds,
        )
        return self._failure

    def clear_failure(self) -> None:
        self._failure = None

    def limit_rates(self, limiter: RateLimiter | None) -> None:
        """Enforce a product's declared rate limits (``rate_limits``, NB-094): a read over
        a window raises ``RateLimitedError`` with its ``Retry-After``; ``None`` lifts them."""
        self._rate_limiter = limiter

    async def _enter(self, operation: str) -> None:
        self.operations.append(operation)
        failure = self._failure
        if failure is not None and operation in failure.operations:
            if failure.times is not None:
                failure.times -= 1
                if failure.times == 0:
                    self._failure = None
            await self._fail(failure)
        if self._rate_limiter is not None and operation in RATE_LIMITED_READS:
            self._rate_limiter.check(operation)
        if self._secrets is not None:
            await self._authenticate_like_the_real_connector(self._secrets)

    async def _authenticate_like_the_real_connector(self, secrets: SecretsProvider) -> None:
        """Read the token the real connector would read; the value is never stored."""
        await secrets.get(f"{self.connector_id}/api-token")

    async def _fail(self, failure: FailureInjection) -> None:
        match failure.mode:
            case FailureMode.TIMEOUT:
                await asyncio.sleep(failure.hang_seconds)
                msg = f"{self.product} did not answer within {failure.hang_seconds:g} s"
                raise ConnectorTimeoutError(msg)
            case FailureMode.SERVER_ERROR:
                msg = f"{self.product}: HTTP 500 Internal Server Error"
                raise ConnectorUnavailableError(msg)
            case FailureMode.RATE_LIMIT:
                msg = f"{self.product}: HTTP 429 Too Many Requests"
                raise RateLimitedError(msg, retry_after_seconds=failure.retry_after_seconds)
            case FailureMode.UNREACHABLE:
                msg = f"{self.product}: connection refused"
                raise ConnectorUnavailableError(msg)

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=self.connector_id,
            product=self.product,
            capabilities=list(self.capabilities),
            actions=[self._actions[key].spec for key in sorted(self._actions)],
            query_kinds=sorted(self._queries),
        )

    async def health(self) -> HealthReport:
        await self._enter("health")
        return HealthReport(state=ConnectorState.OK, message=f"{self.product} (simulated) ok")

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        if since.tzinfo is None or since.utcoffset() is None:
            msg = "HTTP 400 Bad Request: since must carry a time zone"
            raise PermanentConnectorError(msg)
        await self._enter("fetch_events")
        selected = [event for event in self._events if event.occurred_at >= since]
        return [event.model_copy(deep=True) for event in sorted(selected, key=_occurred)]

    async def fetch_inventory(self) -> list[InventoryItem]:
        await self._enter("fetch_inventory")
        return self._inventory()

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        await self._enter("query")
        if self._rate_limiter is not None:
            self._rate_limiter.check(f"query:{kind}")
        route = self._queries.get(kind)
        if route is None:
            raise self._not_found(f"query kind {kind!r}")
        items = copy.deepcopy(route.run(params))
        return QueryResult(
            kind=kind, items=items[:MAX_QUERY_ITEMS], truncated=len(items) > MAX_QUERY_ITEMS
        )

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        await self._enter("execute")
        route = self._actions.get(action_id)
        if route is None:
            raise self._not_found(f"action {action_id!r}")
        if dry_run and not route.spec.supports_dry_run:
            msg = f"HTTP 400 Bad Request: {action_id} has no dry run"
            raise PermanentConnectorError(msg)
        if not idempotency_key.strip():
            msg = "HTTP 400 Bad Request: idempotency key is required"
            raise PermanentConnectorError(msg)
        params_json = params.model_dump_json()
        recorded = None if dry_run else self._idempotency.get(idempotency_key)
        if recorded is not None:
            if recorded.action_id != action_id or recorded.params_json != params_json:
                msg = "HTTP 409 Conflict: idempotency key was used for a different request"
                raise PermanentConnectorError(msg)
            return recorded.result.model_copy(deep=True)
        outcome = route.run(params, dry_run)
        data: Payload = copy.deepcopy(outcome.data)
        data["clientRequestId"] = idempotency_key
        result = ExecutionResult(
            dry_run=dry_run,
            targets=outcome.targets if outcome.targets is not None else params.targets(),
            message=outcome.message,
            data=data,
        )
        if not dry_run:
            self._idempotency[idempotency_key] = _Recorded(action_id, params_json, result)
        return result.model_copy(deep=True)

    def snapshot(self) -> Payload:
        """State plus event IDs. Equal snapshots mean nothing changed."""
        return {
            "state": copy.deepcopy(self._state()),
            "events": [event.id for event in self._events],
        }


def _occurred(event: ConnectorEvent) -> datetime:
    return event.occurred_at
