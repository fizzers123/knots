"""``DeclarativeConnector``: the ``Connector`` protocol on a compiled definition and its
broker (ADR 0018 section 4, CN-012).

- ``describe`` from the manifest and the kinds (``ActionSpec`` of each kind with the
  definition's effective risk class, blast radius and timeout, CG10);
- ``health``, ``fetch_events``, ``fetch_inventory`` and ``query`` in read mode, through
  the paging strategies and the mapping engine (``fetch_*`` read the block of the role:
  a source's, or an action product's own events and inventory in the connector block);
  query params are validated against the query kind's params model and every result
  item against its result model (CG8);
- ``execute`` through one request or ``forEach`` (one request per item, each counted
  against the write budget, CG12), with ``native`` dry runs (the broker writes the flag;
  only with the purity proof) or ``preview`` dry runs (writes rendered, never sent).
  A script runs only through the ``ScriptRunner`` the process passes (the worker's
  sandbox, CN-023's ``SandboxScriptRunner``, behind ``BrokerChannel``) with the run's
  ``BrokerSession``; without one (the API, K4) it is refused.

Always called through ``ConnectorRunner`` (unchanged): timeouts, the breaker,
revalidation and redaction stay there. Nothing uses this class before CN-014's loader and
CN-021's cut-over.

**Sealing** (ND3, NB-012): with a ``Sealer`` (``sealer=``), every list read seals every
fetched item through its sink before anything is returned (``seal.py``): ``fetch_events``
and ``fetch_inventory`` with step ``intake``, ``query`` with step ``request``, and the
``*_sealed`` variants return the sealed set with the result. ``health`` and ``execute``
are never sealed (ND7, ND9). Without a sealer every method runs exactly as before.
"""

from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import Final, NoReturn, Protocol

from pydantic import ValidationError

from vibesoar_connector_sdk.broker.broker import BrokerSession, RequestBroker, current_run_marks
from vibesoar_connector_sdk.broker.mapping import (
    RecordMappingError,
    map_event,
    map_inventory_item,
)
from vibesoar_connector_sdk.broker.refusals import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
)
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.broker.seal import SealedRead, Sealer, SealFailedError
from vibesoar_connector_sdk.catalog import ActionParams, ActionSpec
from vibesoar_connector_sdk.http import parse_response
from vibesoar_connector_sdk.kinds import (
    ACTION_KINDS,
    QUERY_KINDS,
    QUERY_NAMESPACES,
    ActionKind,
    KindViolationError,
    QueryKind,
)
from vibesoar_connector_sdk.kinds.cti import status_summary
from vibesoar_connector_sdk.models import (
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.plan import (
    TAXII_STATUS_ACTION,
    TAXII_STATUS_QUERY,
    CompiledDefinition,
    ConnectorPlan,
    DryRunMode,
    Effect,
    EventsPlan,
    ForEachImplementation,
    InventoryPlan,
    PagingStrategy,
    RequestImplementation,
    ResponseModel,
    ScriptImplementation,
    SourcePlan,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ConnectorRole
from vibesoar_contracts.cti import TaxiiStatus
from vibesoar_contracts.enums import ConnectorImplementation, ConnectorState
from vibesoar_contracts.layers import BronzeStep


def resolve_query_kind(name: str, action_namespaces: frozenset[str]) -> QueryKind | None:
    """The query kind a definition means by ``name`` (``device``). A name several areas
    answer (``user``: Active Directory and Entra ID) is resolved by the definition's
    action areas; anything still ambiguous is ``None``."""
    candidates = [kind for kind in QUERY_KINDS.values() if kind.name == name]
    if len(candidates) > 1:
        candidates = [kind for kind in candidates if kind.namespace in action_namespaces]
    return candidates[0] if len(candidates) == 1 else None


class ScriptRunner(Protocol):
    """Runs a script action in the worker's sandbox (CG15, K4): CN-023's
    ``vibesoar_worker.connectors.scripts.SandboxScriptRunner``."""

    async def run_script(
        self,
        session: BrokerSession,
        implementation: ScriptImplementation,
        params: ActionParams,
        *,
        base_path: str,
        timeout_seconds: float,
    ) -> ExecutionResult: ...


EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
"""A query's ``added_after`` is never before it (AN-034)."""
HEALTH_MODELS: Final = frozenset({ResponseModel.HEALTH_REPORT, ResponseModel.STATUS_OK})
"""What a health request may answer: KNOTS' health shape, or a product's own health API
whose ``200`` is ``ok`` (FT-021)."""


class DeclarativeConnector:
    """One definition, one broker, one role (``source``, ``connector`` or ``both``).
    ``scripts`` runs the definition's script actions; without it they are refused.
    ``sealer`` seals every item of every list read before it is returned (ND3)."""

    def __init__(
        self,
        compiled: CompiledDefinition,
        broker: RequestBroker,
        *,
        role: ConnectorRole | None = None,
        scripts: ScriptRunner | None = None,
        sealer: Sealer | None = None,
    ) -> None:
        self._id = compiled.id
        self._scripts = scripts
        self._sealer = sealer
        if broker.compiled != compiled:
            self._unsupported()
        self._compiled = compiled
        self._broker = broker
        self._role = role if role is not None else compiled.role
        if (self._role is not ConnectorRole.CONNECTOR and compiled.source is None) or (
            self._role is not ConnectorRole.SOURCE and compiled.connector is None
        ):
            self._unsupported()
        self._action_kinds: dict[str, ActionKind] = {}
        self._specs: list[ActionSpec] = []
        self._query_kinds: dict[str, QueryKind] = {}
        self._check_source()
        self._check_connector()

    def __repr__(self) -> str:
        return f"DeclarativeConnector({self._id!r}, role={self._role.value})"

    @property
    def connector_id(self) -> str:
        return self._id

    @property
    def role(self) -> ConnectorRole:
        return self._role

    def _unsupported(self, request: str | None = None) -> NoReturn:
        raise BrokerRefusedError(self._id, request, BrokerRefusal.DEFINITION_UNSUPPORTED)

    def _response_model(self, name: str) -> ResponseModel | None:
        response = self._compiled.requests[name].response
        return response.model if response is not None else None

    def _status_query(self, request: str, query_kind: QueryKind) -> bool:
        """``cti.status`` answering ``taxii_status``: the one read of a single object."""
        return (
            query_kind.id == TAXII_STATUS_QUERY
            and self._response_model(request) is ResponseModel.TAXII_STATUS
        )

    def _taxii_status(self, request: str, body: JsonValue) -> dict[str, JsonValue]:
        """A TAXII status as its summary: id, state and counts only (AN-034). A status
        that does not validate, or names an id that is no path segment, is refused."""
        try:
            return status_summary(TaxiiStatus.model_validate(body))
        except ValidationError:
            raise BrokerResponseError(self._id, request, BrokerRefusal.ENVELOPE_INVALID) from None

    def _taxii_since(
        self, request: str, query_kind: QueryKind, params: Mapping[str, JsonValue]
    ) -> datetime | None:
        """Under ``taxii`` paging, the pager's first ``added_after`` is the kind's
        ``added_after`` param (AN-034), validated by the kind and never before the epoch.
        No other param reaches the pager, and no other paging takes it."""
        if self._compiled.requests[request].paging.strategy is not PagingStrategy.TAXII:
            return None
        validated = query_kind.params_model.model_validate(dict(params))
        since = getattr(validated, "added_after", None)
        if not isinstance(since, datetime):
            return None
        if since.tzinfo is None or since < EPOCH:
            raise BrokerRefusedError(self._id, request, BrokerRefusal.INPUT_REFUSED)
        return since

    def _require_envelope(self, name: str) -> None:
        """A list read without an envelope is refused."""
        response = self._compiled.requests[name].response
        if response is None or response.envelope is None:
            self._unsupported(name)

    def _check_source(self) -> None:
        source = self._compiled.source
        if source is None:
            return
        if self._response_model(source.health) not in HEALTH_MODELS:
            self._unsupported(source.health)
        for plan in (source.events, source.inventory):
            if plan is not None:
                self._require_envelope(plan.request)

    def _check_connector(self) -> None:
        """A connector block without actions is a requests notebook (NB-020): it has no
        actions until NB-050, so its queries resolve in the connector's own namespaces."""
        plan = self._compiled.connector
        if plan is None:
            return
        if plan.health is not None and self._response_model(plan.health) not in HEALTH_MODELS:
            self._unsupported(plan.health)
        for read in (plan.events, plan.inventory):
            if read is not None:
                self._require_envelope(read.request)
        for action_id, implementation in plan.actions.items():
            kind = ACTION_KINDS.get(action_id)
            if kind is None or implementation.dry_run_mode not in kind.dry_run_modes:
                self._unsupported()
            try:
                spec = kind.spec(
                    self._id,
                    risk_class=implementation.risk_class,
                    blast_radius_limit=implementation.blast_radius_limit,
                    timeout_seconds=(
                        None
                        if implementation.timeout_seconds is None
                        else float(implementation.timeout_seconds)
                    ),
                    implementation=implementation.implementation,
                )
            except KindViolationError:
                self._unsupported()
            if not isinstance(implementation, ScriptImplementation):
                model = self._response_model(implementation.request)
                status = (
                    model is ResponseModel.TAXII_STATUS
                    and action_id == TAXII_STATUS_ACTION
                    and isinstance(implementation, RequestImplementation)
                )
                if model not in {None, ResponseModel.EXECUTION_RESULT} and not status:
                    self._unsupported(implementation.request)
            self._action_kinds[action_id] = kind
            self._specs.append(spec)
        namespaces = frozenset(kind.namespace for kind in self._action_kinds.values())
        requests_notebook = not namespaces
        if requests_notebook:
            namespaces = QUERY_NAMESPACES.get(self._id, frozenset())
        for name, request in plan.queries.items():
            query_kind = resolve_query_kind(name, namespaces)
            if query_kind is None:
                self._unsupported(request)
            try:
                query_kind.check_implementation(ConnectorImplementation.DECLARATIVE)
            except KindViolationError:
                self._unsupported(request)
            if not self._status_query(request, query_kind):
                self._require_envelope(request)
            self._query_kinds[name] = query_kind

    async def describe(self) -> ConnectorDescription:
        offers = self._role is not ConnectorRole.SOURCE
        return ConnectorDescription(
            id=self._id,
            product=self._compiled.product,
            capabilities=list(self._compiled.capabilities),
            actions=list(self._specs) if offers else [],
            query_kinds=list(self._query_kinds) if offers else [],
        )

    def _health_request(self) -> tuple[str, str]:
        source, plan = self._compiled.source, self._compiled.connector
        if self._role is not ConnectorRole.SOURCE and plan is not None and plan.health:
            return plan.health, plan.base_path
        if source is not None:
            return source.health, source.base_path
        raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)

    async def health(self) -> HealthReport:
        """A ``status_ok`` health request is healthy when the product answered 200."""
        name, base_path = self._health_request()
        body = await self._broker.reader().send(name, Inputs(), base_path=base_path)
        if self._response_model(name) is ResponseModel.STATUS_OK:
            return HealthReport(state=ConnectorState.OK)
        return parse_response(HealthReport, body, service=self._id)

    def _read_blocks(self) -> list[SourcePlan | ConnectorPlan]:
        """The blocks ``fetch_events`` and ``fetch_inventory`` read, in order: a source
        reads its source block, a connector its connector block (an action product's own
        events and inventory), ``both`` the source block first."""
        source, plan = self._compiled.source, self._compiled.connector
        blocks: list[SourcePlan | ConnectorPlan] = []
        if self._role is not ConnectorRole.CONNECTOR and source is not None:
            blocks.append(source)
        if self._role is not ConnectorRole.SOURCE and plan is not None:
            blocks.append(plan)
        return blocks

    def _events_plan(self) -> tuple[EventsPlan, str]:
        for block in self._read_blocks():
            if block.events is not None:
                return block.events, block.base_path
        raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)

    def _inventory_plan(self) -> tuple[InventoryPlan, str]:
        for block in self._read_blocks():
            if block.inventory is not None:
                return block.inventory, block.base_path
        raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        if self._sealer is not None:
            return (await self.fetch_events_sealed(since)).value
        plan, base_path = self._events_plan()
        collected = await self._broker.reader().collect(
            plan.request, Inputs(cursor_since=since), base_path=base_path
        )
        try:
            return [map_event(plan.record, record) for record in collected.items]
        except RecordMappingError as error:
            raise self._record_invalid(plan.request, error.field) from None

    async def fetch_inventory(self) -> list[InventoryItem]:
        if self._sealer is not None:
            return (await self.fetch_inventory_sealed()).value
        plan, base_path = self._inventory_plan()
        collected = await self._broker.reader().collect(plan.request, Inputs(), base_path=base_path)
        try:
            return [map_inventory_item(plan.record, record) for record in collected.items]
        except RecordMappingError as error:
            raise self._record_invalid(plan.request, error.field) from None

    def _record_invalid(self, request: str, field: str) -> BrokerResponseError:
        return BrokerResponseError(self._id, request, BrokerRefusal.RECORD_INVALID, field)

    def _require_sealer(self, request: str | None) -> Sealer:
        """Fail closed: a sealed read without a sink is refused."""
        if self._sealer is None:
            raise SealFailedError(self._id, request)
        return self._sealer

    async def fetch_events_sealed(
        self, since: datetime, *, step: BronzeStep = BronzeStep.INTAKE
    ) -> SealedRead[list[ConnectorEvent]]:
        """``fetch_events`` with every item sealed first. A record that does not map is a
        sealed ``transport_schema`` reject here, not a failed call: the intake's per-item
        rule (one poison item never blocks a source)."""
        plan, base_path = self._events_plan()
        sealer = self._require_sealer(plan.request)
        return await sealer.collect(
            self._broker.reader(),
            plan.request,
            Inputs(cursor_since=since),
            base_path=base_path,
            step=step,
            build=sealer.events(plan.record),
        )

    async def fetch_inventory_sealed(
        self, *, step: BronzeStep = BronzeStep.INTAKE
    ) -> SealedRead[list[InventoryItem]]:
        plan, base_path = self._inventory_plan()
        sealer = self._require_sealer(plan.request)
        return await sealer.collect(
            self._broker.reader(),
            plan.request,
            Inputs(),
            base_path=base_path,
            step=step,
            build=sealer.inventory(plan.record),
        )

    async def query_sealed(
        self,
        kind: str,
        params: Mapping[str, JsonValue],
        *,
        step: BronzeStep = BronzeStep.REQUEST,
    ) -> SealedRead[QueryResult]:
        """``query`` with every item sealed first (step ``request``). The result model is
        checked after the seal, as before (``record_invalid`` fails the call); items cut at
        the kind's ``maxItems`` stay sealed but are not delivered. A TAXII status is
        KNOTS's own POST's, not product data: it is read by ``query`` only."""
        plan = self._compiled.connector
        request, base_path = self._connector_plan_request(
            plan.queries.get(kind) if plan is not None else None
        )
        sealer = self._require_sealer(request)
        query_kind = self._query_params(kind, request, params)
        if self._status_query(request, query_kind):
            raise BrokerRefusedError(self._id, request, BrokerRefusal.DEFINITION_UNSUPPORTED)
        read = await sealer.collect(
            self._broker.reader(),
            request,
            Inputs(
                params=dict(params),
                query_kind=kind,
                cursor_since=self._taxii_since(request, query_kind, params),
            ),
            base_path=base_path,
            step=step,
            build=sealer.raw(kind),
        )
        result = self._query_result(kind, query_kind, request, read.value, read.truncated)
        sealed = read.sealed.limited(query_kind.max_items)
        return SealedRead(result, sealed, truncated=result.truncated, pages=read.pages)

    def _connector_plan_request(self, name: str | None) -> tuple[str, str]:
        plan = self._compiled.connector
        if plan is None or name is None or self._role is ConnectorRole.SOURCE:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)
        return name, plan.base_path

    def _query_params(self, kind: str, request: str, params: Mapping[str, JsonValue]) -> QueryKind:
        query_kind = self._query_kinds[kind]
        try:
            query_kind.params_model.model_validate(dict(params))
        except ValidationError:
            raise BrokerRefusedError(self._id, request, BrokerRefusal.PARAMS_REFUSED) from None
        return query_kind

    def _query_result(
        self,
        kind: str,
        query_kind: QueryKind,
        request: str,
        items: list[dict[str, JsonValue]],
        truncated: bool,
    ) -> QueryResult:
        result_model = query_kind.result_model
        if result_model is not None:
            for item in items:
                try:
                    result_model.model_validate(item)
                except ValidationError as error:
                    loc = error.errors(include_input=False, include_url=False)[0]["loc"]
                    raise self._record_invalid(request, str(loc[0]) if loc else "<item>") from None
        truncated = truncated or len(items) > query_kind.max_items
        return QueryResult(kind=kind, items=items[: query_kind.max_items], truncated=truncated)

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        if self._sealer is not None:
            return (await self.query_sealed(kind, params)).value
        plan = self._compiled.connector
        request, base_path = self._connector_plan_request(
            plan.queries.get(kind) if plan is not None else None
        )
        query_kind = self._query_params(kind, request, params)
        inputs = Inputs(
            params=dict(params),
            query_kind=kind,
            cursor_since=self._taxii_since(request, query_kind, params),
        )
        if self._status_query(request, query_kind):
            body = await self._broker.reader().send(request, inputs, base_path=base_path)
            item = self._taxii_status(request, body)
            return self._query_result(kind, query_kind, request, [item], False)
        collected = await self._broker.reader().collect(request, inputs, base_path=base_path)
        return self._query_result(kind, query_kind, request, collected.items, collected.truncated)

    async def execute(
        self,
        action_id: str,
        params: ActionParams,
        *,
        dry_run: bool,
        idempotency_key: str,
    ) -> ExecutionResult:
        plan = self._compiled.connector
        implementation = plan.actions.get(action_id) if plan is not None else None
        if plan is None or implementation is None or self._role is ConnectorRole.SOURCE:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.NOT_OFFERED)
        kind = self._action_kinds[action_id]
        if not isinstance(params, kind.params_model):
            raise BrokerRefusedError(self._id, None, BrokerRefusal.PARAMS_REFUSED)
        if isinstance(implementation, ScriptImplementation):
            return await self._script(
                plan.base_path, kind, implementation, params, dry_run, idempotency_key
            )
        return await self._run(
            plan.base_path, kind, implementation, params, dry_run, idempotency_key
        )

    async def _script(
        self,
        base_path: str,
        kind: ActionKind,
        implementation: ScriptImplementation,
        params: ActionParams,
        dry_run: bool,
        idempotency_key: str,
    ) -> ExecutionResult:
        """A script only in the worker's sandbox (CG15, K4), through the run's session:
        the same read mode, write budget and ``testing`` rule as a declarative action."""
        if self._scripts is None:
            raise BrokerRefusedError(self._id, None, BrokerRefusal.DEFINITION_UNSUPPORTED)
        session = self._broker.action_session(
            kind,
            params,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            testing=current_run_marks().testing,
        )
        timeout = implementation.timeout_seconds or kind.timeout_ceiling_seconds
        return await self._scripts.run_script(
            session, implementation, params, base_path=base_path, timeout_seconds=float(timeout)
        )

    async def _run(
        self,
        base_path: str,
        kind: ActionKind,
        implementation: RequestImplementation | ForEachImplementation,
        params: ActionParams,
        dry_run: bool,
        idempotency_key: str,
    ) -> ExecutionResult:
        """A dry run of a write in ``preview`` mode renders and checks every request but
        sends none. A ``taxii_status`` answer comes from exactly one request, never
        ``forEach`` (the load check, CG10)."""
        broker = self._broker
        name = implementation.request
        session = broker.action_session(
            kind,
            params,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            testing=current_run_marks().testing,
        )
        targets = list(dict.fromkeys(params.targets()))
        base = Inputs(
            params=params.model_dump(mode="json"),
            action_id=kind.id,
            action_params_type=type(params).__name__,
        )
        runs = self._per_item(base, implementation, name)
        request = broker.request(name)
        if (
            dry_run
            and implementation.dry_run_mode is DryRunMode.PREVIEW
            and request.effect is Effect.WRITE
        ):
            for inputs in runs:
                broker.render(name, inputs, base_path=base_path)
            return ExecutionResult(
                dry_run=True,
                targets=targets,
                message=f"preview: {len(runs)} {name} request(s) rendered, none sent",
                data={"requests": len(runs)},
            )
        answers = [await session.send(name, inputs, base_path=base_path) for inputs in runs]
        if self._response_model(name) is ResponseModel.TAXII_STATUS:
            [answer] = answers
            return ExecutionResult(
                dry_run=dry_run, targets=targets, data=self._taxii_status(name, answer)
            )
        if self._response_model(name) is not ResponseModel.EXECUTION_RESULT:
            return ExecutionResult(dry_run=dry_run, targets=targets)
        results = [parse_response(ExecutionResult, a, service=self._id) for a in answers]
        if len(results) == 1:
            return results[0]
        merged = list(dict.fromkeys(t for result in results for t in result.targets))
        message = next((r.message for r in results if r.message), None)
        return ExecutionResult(
            dry_run=dry_run, targets=merged, message=message, data={"requests": len(results)}
        )

    def _per_item(
        self,
        base: Inputs,
        implementation: RequestImplementation | ForEachImplementation,
        name: str,
    ) -> list[Inputs]:
        if isinstance(implementation, RequestImplementation):
            return [base]
        values: JsonValue = dict(base.params or {})
        for key in implementation.for_each[1:]:
            values = values.get(key) if isinstance(values, dict) else None
        if not isinstance(values, list):
            raise BrokerRefusedError(self._id, name, BrokerRefusal.INPUT_REFUSED)
        return [replace(base, item=value, has_item=True) for value in values]
