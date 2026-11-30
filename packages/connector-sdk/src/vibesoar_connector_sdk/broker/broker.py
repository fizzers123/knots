"""The request broker: a named request becomes one HTTP call for one instance (ADR 0018
section 4, CG1 to CG7, CG12 to CG14, CG16).

``RequestBroker`` is the only object that holds an instance's base URL and its secret
references. Content (a declarative definition or a script) can only ask it for a named
request with inputs. On every call it:

- refuses a stopped instance (``instance_stopped``, K18);
- refuses a write in read mode (``write_in_read_mode``: reads, dry runs, previews,
  shadows), a non-``GET`` read or a native dry run without the purity proof
  (``read_not_proven``), a write in a ``testing`` run (``testing_dry_run_only``) and the
  write beyond ``len(targets) x writesPerTarget`` (``write_budget_exceeded``);
- renders the request with the closed filter set and checks the path, the headers and
  the inputs (``path_refused``, ``header_refused``, ``input_refused``);
- writes the run's dry-run flag and attaches the idempotency key where the definition
  says; content can set neither;
- attaches the credential of its scheme (``auth.py``) at the transport, which connects
  only to checked, pinned addresses (``egress_denied``);
- redacts the answer and every error message before anything else sees them;
- logs the connector, the request name, the effect, the outcome, the duration and a
  code, never a rendered path, a query, a header value, a body or an answer.

A request with ``mediaType: taxii`` (AN-030, ADR 0030 CT1) sends and expects the TAXII
2.1 media type: a success answer of another type or ``version`` is ``envelope_invalid``
(detail ``media_type_refused``), and so is one that is not a JSON object (AN-032: every
TAXII resource is one; detail ``envelope_invalid``). Its ``taxii`` paging is
``plan.TaxiiPager`` over the answers (``added_after`` from the inputs' cursor,
``X-TAXII-Date-Added-Last`` kept), and ``Collected.cursor`` is where the next read starts.
"""

import logging
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Final

from vibesoar_connector_sdk.broker.auth import Clock, build_auth
from vibesoar_connector_sdk.broker.instance import ConnectorInstance
from vibesoar_connector_sdk.broker.paging import (
    Page,
    PagingRefused,
    StatementPage,
    chunk_path,
    next_link_query,
    unwrap,
    unwrap_chunk,
    unwrap_statement,
)
from vibesoar_connector_sdk.broker.refusals import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
)
from vibesoar_connector_sdk.broker.render import (
    Inputs,
    RenderedRequest,
    RenderRefused,
    check_path,
    header_allowed,
    render_request,
    set_pointer,
)
from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.errors import (
    CircuitOpenError,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
    SecretNotFoundError,
)
from vibesoar_connector_sdk.http import (
    IDEMPOTENCY_HEADER,
    AsyncTransport,
    EgressDeniedError,
    HttpAnswer,
    HttpTransport,
    check_base_url,
)
from vibesoar_connector_sdk.http import Method as HttpMethod
from vibesoar_connector_sdk.kinds import ActionKind
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    Effect,
    Envelope,
    IdempotencyKind,
    MediaType,
    Method,
    PagingStrategy,
    RequestSpec,
    TaxiiPager,
    TaxiiPagingError,
    TaxiiPagingRefusal,
    TaxiiRequest,
    read_taxii_page,
)
from vibesoar_connector_sdk.secrets import SecretRedactor, SecretsProvider
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import (
    DATE_ADDED_LAST,
    TAXII_MEDIA_TYPE,
    TAXII_RESPONSE_HEADERS,
    taxii_media_type,
)

log = logging.getLogger("vibesoar.connector.broker")

LOG_EVENT: Final = "connector_request"
_HTTP_METHODS: Final[Mapping[Method, HttpMethod]] = {
    Method.GET: "GET",
    Method.POST: "POST",
    Method.PUT: "PUT",
    Method.PATCH: "PATCH",
    Method.DELETE: "DELETE",
}


@dataclass(frozen=True)
class RunMarks:
    """Facts of the current action run the ``Connector`` protocol has no parameter for.
    The action engine sets them around the runner's call (``run_marks``); the broker
    reads them. ``testing``: a canary or scenario run, dry only (CG14)."""

    testing: bool = False


_MARKS: ContextVar[RunMarks | None] = ContextVar("vibesoar_broker_run_marks", default=None)
_UNMARKED: Final = RunMarks()


@contextmanager
def run_marks(*, testing: bool) -> Iterator[RunMarks]:
    """Marks every broker call inside the block (the same task and its awaits)."""
    marks = RunMarks(testing=testing)
    token = _MARKS.set(marks)
    try:
        yield marks
    finally:
        _MARKS.reset(token)


def current_run_marks() -> RunMarks:
    return _MARKS.get() or _UNMARKED


def write_budget(kind: ActionKind, params: ActionParams) -> int:
    """CG12: ``len(set(targets)) x writesPerTarget``.

    **Zero targets, zero writes.** A run whose params name no target (today only the
    tier-0 kinds ``pam.checkout_account``, ``pam.checkin_account`` and
    ``pam.terminate_session``, which no definition may implement, CG19) can read and
    preview through the broker but never write: nothing bounds what such a write would
    touch, so it stays with a code connector. A future kind without targets needs a
    release that gives it targets or keeps it in code.
    """
    return len(set(params.targets())) * kind.writes_per_target


def error_code(error: BaseException) -> str:
    """The log code of an error: a refusal code or the error family, never its text."""
    if isinstance(error, BrokerRefusedError | BrokerResponseError):
        return error.code.value
    if isinstance(error, EgressDeniedError):
        return BrokerRefusal.EGRESS_DENIED.value
    if isinstance(error, CircuitOpenError):
        return "circuit_open"
    if isinstance(error, ConnectorTimeoutError):
        return "timeout"
    if isinstance(error, RateLimitedError):
        return "rate_limited"
    if isinstance(error, InvalidConnectorResponseError):
        return "invalid_response"
    if isinstance(error, PermanentConnectorError):
        return "product_refused"
    return "unavailable"


def redacted_error(error: ConnectorError, redactor: SecretRedactor) -> ConnectorError:
    """The same error family with a redacted message: a product that echoes the token in
    an error code (``HTTP 400 (<token>)``) never gets it to the caller."""
    if isinstance(error, BrokerRefusedError | BrokerResponseError):
        return error
    text = redactor.redact_text(str(error))
    if isinstance(error, RateLimitedError):
        return RateLimitedError(text, retry_after_seconds=error.retry_after_seconds)
    if isinstance(error, CircuitOpenError):
        return CircuitOpenError(text)
    if isinstance(error, ConnectorTimeoutError):
        return ConnectorTimeoutError(text)
    if isinstance(error, InvalidConnectorResponseError):
        return InvalidConnectorResponseError(text)
    if isinstance(error, PermanentConnectorError):
        return PermanentConnectorError(text)
    return ConnectorUnavailableError(text)


@dataclass(frozen=True, repr=False)
class Collected:
    """Every record of a paged read, the ``truncated`` flag and the number of pages."""

    items: list[dict[str, JsonValue]] = field(default_factory=list)
    truncated: bool = False
    pages: int = 0
    cursor: datetime | None = None
    """``taxii``: the newest ``X-TAXII-Date-Added-Last`` of the read, never earlier than
    the inputs' cursor; ``None`` for every other strategy."""

    def __repr__(self) -> str:
        return f"Collected(items={len(self.items)}, pages={self.pages})"


class RequestBroker:
    """One per connector instance. See the module docstring for what it enforces.

    ``transport`` must be built for the instance's base URL with an egress guard
    (``HttpTransport(..., egress=EgressPolicy.from_env())``); without one the broker
    refuses to exist (``egress_denied``). ``proven``: the names of the requests whose
    purity proof passed for this version (non-``GET`` reads and native dry runs, CG7,
    K6). ``read_only``: a shadow's or a candidate's broker, which never writes.
    """

    def __init__(
        self,
        instance: ConnectorInstance,
        compiled: CompiledDefinition,
        secrets: SecretsProvider,
        transport: HttpTransport,
        *,
        proven: frozenset[str] = frozenset(),
        read_only: bool = False,
        token_transport: AsyncTransport | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        connector_id = compiled.id
        if instance.connector_id != connector_id or not proven <= set(compiled.requests):
            raise BrokerRefusedError(connector_id, None, BrokerRefusal.DEFINITION_UNSUPPORTED)
        guard = transport.egress
        try:
            expected = check_base_url(
                instance.base_url, plain_http_hosts=transport.policy.plain_http_hosts
            )
        except ValueError:
            raise BrokerRefusedError(connector_id, None, BrokerRefusal.EGRESS_DENIED) from None
        if guard is None or transport.base_url != expected:
            raise BrokerRefusedError(connector_id, None, BrokerRefusal.EGRESS_DENIED)
        self._instance = instance
        self._compiled = compiled
        self._secrets = secrets
        self._transport = transport
        self._proven = proven
        self._read_only = read_only
        self._auth = build_auth(
            compiled.auth,
            instance,
            secrets,
            egress=guard,
            policy=transport.policy,
            resolver=transport.resolver,
            token_transport=token_transport,
            clock=clock,
        )

    def __repr__(self) -> str:
        return (
            f"RequestBroker({self.connector_id!r}, requests={len(self._compiled.requests)}, "
            f"read_only={self._read_only})"
        )

    @property
    def connector_id(self) -> str:
        return self._compiled.id

    @property
    def compiled(self) -> CompiledDefinition:
        return self._compiled

    @property
    def read_only(self) -> bool:
        return self._read_only

    @property
    def enabled(self) -> bool:
        return self._instance.enabled

    @property
    def base_url(self) -> str:
        """The instance's base URL, for the next-link check only (never logged)."""
        return self._transport.base_url

    @property
    def redactor(self) -> SecretRedactor:
        return self._secrets.redactor

    @property
    def instance_attributes(self) -> Mapping[str, str]:
        return dict(self._instance.attributes)

    def proven(self, request: str) -> bool:
        return request in self._proven

    def reader(self) -> "BrokerSession":
        """Reads only: ``health``, ``fetch_events``, ``fetch_inventory``, ``query``."""
        return BrokerSession(self, read_mode=True, dry_run=False, testing=False, budget=0)

    def action_session(
        self,
        kind: ActionKind,
        params: ActionParams,
        *,
        dry_run: bool,
        idempotency_key: str,
        testing: bool = False,
    ) -> "BrokerSession":
        """One action run. Read mode for a dry run, a ``testing`` run and a read-only
        broker; the write budget from the kind and the params' targets."""
        return BrokerSession(
            self,
            read_mode=self._read_only or dry_run or testing,
            dry_run=dry_run,
            testing=testing,
            budget=write_budget(kind, params),
            idempotency_key=idempotency_key,
            action_id=kind.id,
        )

    def request(self, name: str) -> RequestSpec:
        spec = self._compiled.requests.get(name)
        if spec is None:
            raise BrokerRefusedError(self.connector_id, name, BrokerRefusal.UNKNOWN_REQUEST)
        return spec

    def render(self, name: str, inputs: Inputs, *, base_path: str) -> RenderedRequest:
        """The request as it would be sent, without auth and without sending it (the plan
        shadow, CN-021). The instance's attributes are added to the inputs."""
        spec = self.request(name)
        try:
            return render_request(
                spec,
                base_path=base_path,
                inputs=replace(inputs, instance=self.instance_attributes),
                definition_headers=self._compiled.headers,
            )
        except RenderRefused as refused:
            raise BrokerRefusedError(self.connector_id, name, refused.code) from None

    def log_call(self, spec: RequestSpec, started: float, outcome: str, code: str | None) -> None:
        log.info(
            "%s connector=%s request=%s effect=%s outcome=%s duration_ms=%d code=%s",
            LOG_EVENT,
            self.connector_id,
            spec.name,
            spec.effect.value,
            outcome,
            int((time.monotonic() - started) * 1000),
            code or "-",
        )

    async def transmit(
        self,
        spec: RequestSpec,
        rendered: RenderedRequest,
        *,
        query: Mapping[str, str],
        body: JsonValue,
        idempotency_key: str | None,
    ) -> HttpAnswer:
        """``rendered.method`` is the spec's, or ``GET`` for a statement's next chunk."""
        headers = dict(rendered.headers)
        transport_key: str | None = None
        carriage = spec.idempotency
        if idempotency_key is not None and carriage.kind is IdempotencyKind.HEADER:
            name = carriage.header or ""
            if any(existing.lower() == name.lower() for existing in headers):
                raise BrokerRefusedError(self.connector_id, spec.name, BrokerRefusal.HEADER_REFUSED)
            if name.lower() == IDEMPOTENCY_HEADER.lower():
                transport_key = idempotency_key
            elif header_allowed(name) and name.lower() not in {"accept", "content-type"}:
                headers[name] = idempotency_key
            else:
                raise BrokerRefusedError(self.connector_id, spec.name, BrokerRefusal.HEADER_REFUSED)
        retry_safe = spec.effect is Effect.READ or (
            carriage.kind is not IdempotencyKind.NONE and idempotency_key is not None
        )
        taxii = spec.media_type is MediaType.TAXII
        return await self._transport.request_answer(
            _HTTP_METHODS[rendered.method],
            rendered.path,
            auth=self._auth,
            params=dict(query),
            body=body if rendered.has_body else None,
            headers=headers,
            idempotency_key=transport_key,
            idempotent=retry_safe,
            media_type=TAXII_MEDIA_TYPE if taxii else None,
            keep_headers=TAXII_RESPONSE_HEADERS if taxii else (),
        )


@dataclass(frozen=True, repr=False)
class _Answer:
    answer: HttpAnswer

    def __repr__(self) -> str:
        return "_Answer()"


def _outcome(error: ConnectorError) -> str:
    return "refused" if isinstance(error, BrokerRefusedError) else "failed"


class BrokerSession:
    """The calls of one read or one action run, with its mode and its write budget."""

    def __init__(
        self,
        broker: RequestBroker,
        *,
        read_mode: bool,
        dry_run: bool,
        testing: bool,
        budget: int,
        idempotency_key: str | None = None,
        action_id: str | None = None,
    ) -> None:
        self._broker = broker
        self.read_mode = read_mode
        self.dry_run = dry_run
        self.testing = testing
        self.budget = budget
        self._idempotency_key = idempotency_key
        self.action_id = action_id
        self.writes = 0

    def __repr__(self) -> str:
        return (
            f"BrokerSession({self._broker.connector_id!r}, read_mode={self.read_mode}, "
            f"writes={self.writes}/{self.budget})"
        )

    @property
    def broker(self) -> RequestBroker:
        return self._broker

    def _refuse(self, spec: RequestSpec, code: BrokerRefusal) -> BrokerRefusedError:
        return BrokerRefusedError(self._broker.connector_id, spec.name, code)

    def _admit(self, spec: RequestSpec) -> None:
        """CG7, CG12, CG14 and K18, before anything is rendered or sent."""
        broker = self._broker
        if not broker.enabled:
            raise self._refuse(spec, BrokerRefusal.INSTANCE_STOPPED)
        if spec.effect is Effect.READ:
            if spec.method is not Method.GET and not broker.proven(spec.name):
                raise self._refuse(spec, BrokerRefusal.READ_NOT_PROVEN)
            return
        if broker.read_only:
            raise self._refuse(spec, BrokerRefusal.WRITE_IN_READ_MODE)
        if self.testing and not self.dry_run:
            raise self._refuse(spec, BrokerRefusal.TESTING_DRY_RUN_ONLY)
        if self.read_mode:
            native = self.dry_run and spec.native_dry_run_pointer is not None
            if not native:
                raise self._refuse(spec, BrokerRefusal.WRITE_IN_READ_MODE)
            if not broker.proven(spec.name):
                raise self._refuse(spec, BrokerRefusal.READ_NOT_PROVEN)
        if self.writes + 1 > self.budget:
            raise self._refuse(spec, BrokerRefusal.WRITE_BUDGET_EXCEEDED)

    async def send(
        self,
        name: str,
        inputs: Inputs,
        *,
        base_path: str,
        query: Mapping[str, str] | None = None,
    ) -> JsonValue:
        """One request. ``query`` replaces the rendered query (a checked next link's or
        the skip/top keys); the path and the body are always the broker's own."""
        _rendered, body = await self._send(name, inputs, base_path=base_path, query=query)
        return body

    async def _send(
        self,
        name: str,
        inputs: Inputs,
        *,
        base_path: str,
        query: Mapping[str, str] | None = None,
    ) -> tuple[RenderedRequest, JsonValue]:
        rendered, answer = await self._exchange(name, inputs, base_path=base_path, query=query)
        return rendered, answer.body

    async def _exchange(
        self,
        name: str,
        inputs: Inputs,
        *,
        base_path: str,
        query: Mapping[str, str] | None = None,
    ) -> tuple[RenderedRequest, HttpAnswer]:
        """One request, answered with its redacted body, ``Content-Type`` and kept
        headers. A ``taxii`` request's answer with a body must be the TAXII media type.

        A failed attempt is raised outside the handler: the product's own error (which
        may echo the credential) is not even kept as the redacted error's context.
        Every TAXII 2.1 resource is a JSON object (section 3, AN-032): another type, or
        another JSON value, is not a TAXII answer, also for a health request."""
        broker = self._broker
        spec = broker.request(name)
        started = time.monotonic()
        try:
            self._admit(spec)
            rendered = broker.render(name, inputs, base_path=base_path)
            body = self._body(spec, rendered.body)
        except BrokerRefusedError as refused:
            broker.log_call(spec, started, "refused", refused.code.value)
            raise
        if spec.effect is Effect.WRITE:
            self.writes += 1
        outcome = await self._attempt(spec, rendered, body, query)
        if isinstance(outcome, ConnectorError):
            broker.log_call(spec, started, _outcome(outcome), error_code(outcome))
            raise outcome
        answer = outcome.answer
        if spec.media_type is MediaType.TAXII and answer.body is not None:
            if not taxii_media_type(answer.content_type):
                refusal = TaxiiPagingRefusal.MEDIA_TYPE_REFUSED
            elif not isinstance(answer.body, dict):
                refusal = TaxiiPagingRefusal.ENVELOPE_INVALID
            else:
                refusal = None
            if refusal is not None:
                broker.log_call(spec, started, "failed", BrokerRefusal.ENVELOPE_INVALID.value)
                raise BrokerResponseError(
                    broker.connector_id, spec.name, BrokerRefusal.ENVELOPE_INVALID, refusal.value
                )
        broker.log_call(spec, started, "ok", None)
        return rendered, replace(answer, body=broker.redactor.redact_json(answer.body))

    def _body(self, spec: RequestSpec, body: JsonValue) -> JsonValue:
        """The broker's own values in the body: the run's dry-run flag, the key."""
        if spec.native_dry_run_pointer is not None:
            body = self._set(spec, body, spec.native_dry_run_pointer, self.dry_run)
        carriage = spec.idempotency
        if (
            self._idempotency_key is not None
            and carriage.kind is IdempotencyKind.BODY
            and carriage.body_pointer is not None
        ):
            body = self._set(spec, body, carriage.body_pointer, self._idempotency_key)
        return body

    async def _attempt(
        self,
        spec: RequestSpec,
        rendered: RenderedRequest,
        body: JsonValue,
        query: Mapping[str, str] | None,
    ) -> "_Answer | ConnectorError":
        broker = self._broker
        try:
            answer = await broker.transmit(
                spec,
                rendered,
                query=rendered.query if query is None else query,
                body=body,
                idempotency_key=self._idempotency_key,
            )
        except BrokerRefusedError as refused:
            return refused
        except EgressDeniedError:
            return self._refuse(spec, BrokerRefusal.EGRESS_DENIED)
        except SecretNotFoundError:
            return self._refuse(spec, BrokerRefusal.SECRET_UNAVAILABLE)
        except ConnectorError as error:
            return redacted_error(error, broker.redactor)
        return _Answer(answer)

    def _set(self, spec: RequestSpec, body: JsonValue, pointer: str, value: JsonValue) -> JsonValue:
        try:
            return set_pointer(body, pointer, value)
        except RenderRefused as refused:
            raise self._refuse(spec, refused.code) from None

    async def _send_chunk(
        self, spec: RequestSpec, first: RenderedRequest, path: str, base_path: str
    ) -> JsonValue:
        """``GET`` a statement's next chunk: the checked path below the request's own,
        the request's headers, no query and no body. Admitted as the request itself."""
        broker = self._broker
        started = time.monotonic()
        try:
            self._admit(spec)
            checked = check_path(path, base_path)
        except RenderRefused as refused:
            broker.log_call(spec, started, "refused", refused.code.value)
            raise self._refuse(spec, refused.code) from None
        except BrokerRefusedError as refused:
            broker.log_call(spec, started, "refused", refused.code.value)
            raise
        chunk = replace(first, method=Method.GET, path=checked, query={}, body=None, has_body=False)
        outcome = await self._attempt(spec, chunk, None, {})
        if isinstance(outcome, ConnectorError):
            broker.log_call(spec, started, _outcome(outcome), error_code(outcome))
            raise outcome
        broker.log_call(spec, started, "ok", None)
        return broker.redactor.redact_json(outcome.answer.body)

    def _statement(
        self, spec: RequestSpec, body: JsonValue, page: StatementPage | None, index: int
    ) -> StatementPage:
        try:
            return unwrap_statement(body) if page is None else unwrap_chunk(page, body, index)
        except PagingRefused as refused:
            raise BrokerResponseError(
                self._broker.connector_id, spec.name, refused.code, refused.detail
            ) from None

    async def _collect_statement(
        self, spec: RequestSpec, inputs: Inputs, base_path: str
    ) -> Collected:
        """``statement_chunks``: the statement's first answer, then each next chunk of
        that statement by ``GET`` on its own chunk path (CG3), at most ``maxPages``."""
        broker = self._broker
        limits = broker.compiled.limits
        rendered, body = await self._send(spec.name, inputs, base_path=base_path)
        page = self._statement(spec, body, None, 0)
        items = list(page.items)
        for number in range(1, limits.max_pages + 1):
            if page.next_link is None or page.next_index is None:
                return Collected(items=items, truncated=page.truncated, pages=number)
            if number == limits.max_pages:
                break
            try:
                path = chunk_path(
                    page.next_link,
                    base_url=broker.base_url,
                    path=rendered.path,
                    statement_id=page.statement_id,
                    index=page.next_index,
                )
            except PagingRefused as refused:
                raise BrokerResponseError(broker.connector_id, spec.name, refused.code) from None
            answer = await self._send_chunk(spec, rendered, path, base_path)
            page = self._statement(spec, answer, page, page.next_index)
            items.extend(page.items)
        raise BrokerResponseError(
            broker.connector_id, spec.name, BrokerRefusal.TOO_MANY_PAGES, f"> {limits.max_pages}"
        )

    async def collect(self, name: str, inputs: Inputs, *, base_path: str) -> Collected:
        """Every page of a list read, through the request's paging strategy (CG3, CG5)."""
        broker = self._broker
        spec = broker.request(name)
        envelope = spec.response.envelope if spec.response is not None else None
        if envelope is None:
            raise self._refuse(spec, BrokerRefusal.DEFINITION_UNSUPPORTED)
        if spec.paging.strategy is PagingStrategy.STATEMENT_CHUNKS:
            return await self._collect_statement(spec, inputs, base_path)
        if spec.paging.strategy is PagingStrategy.TAXII:
            return await self._collect_taxii(spec, inputs, base_path)
        limits = broker.compiled.limits
        page_size = limits.page_size
        inputs = replace(inputs, page_size=page_size)
        paging = spec.paging
        items: list[dict[str, JsonValue]] = []
        truncated = False
        query: Mapping[str, str] | None = None
        first_path: str | None = None
        skip = 0
        for number in range(1, limits.max_pages + 1):
            if paging.strategy is PagingStrategy.SKIP_TOP:
                base = broker.render(name, inputs, base_path=base_path).query
                query = {
                    **base,
                    paging.skip_param or "skip": str(skip),
                    paging.top_param or "top": str(page_size),
                }
            rendered, body = await self._send(name, inputs, base_path=base_path, query=query)
            first_path = first_path or rendered.path
            page = self._unwrap(spec, envelope, body)
            items.extend(page.items)
            truncated = truncated or page.truncated
            if paging.strategy is PagingStrategy.NONE:
                return Collected(items=items, truncated=truncated, pages=number)
            if paging.strategy is PagingStrategy.SKIP_TOP:
                if len(page.items) < page_size:
                    return Collected(items=items, truncated=truncated, pages=number)
                skip += page_size
                continue
            if page.next_link is None:
                return Collected(items=items, truncated=truncated, pages=number)
            try:
                query = next_link_query(
                    page.next_link,
                    base_url=broker.base_url,
                    path=first_path,
                    keep=paging.keep,
                )
            except PagingRefused as refused:
                raise BrokerResponseError(broker.connector_id, spec.name, refused.code) from None
        raise BrokerResponseError(
            broker.connector_id, spec.name, BrokerRefusal.TOO_MANY_PAGES, f"> {limits.max_pages}"
        )

    async def _collect_taxii(self, spec: RequestSpec, inputs: Inputs, base_path: str) -> Collected:
        """``taxii`` (ADR 0030 CT1): ``plan.TaxiiPager`` over the answers. The rendered
        query plus the pager's ``added_after``, ``limit`` and ``next``; only ``more`` ends
        the loop; at most ``maxPages`` pages (``too_many_pages``); a broken page is
        ``envelope_invalid`` with the TAXII refusal as its detail."""
        broker = self._broker
        limits = broker.compiled.limits
        pager = TaxiiPager(
            added_after=inputs.cursor_since, limit=limits.page_size, max_pages=limits.max_pages
        )
        inputs = replace(inputs, page_size=limits.page_size)
        base = broker.render(spec.name, inputs, base_path=base_path).query
        items: list[dict[str, JsonValue]] = []
        request: TaxiiRequest | None = pager.first()
        while request is not None:
            query = {**base, **request.query()}
            _rendered, answer = await self._exchange(
                spec.name, inputs, base_path=base_path, query=query
            )
            try:
                page = read_taxii_page(
                    answer.body,
                    content_type=answer.content_type,
                    date_added_last=answer.headers.get(DATE_ADDED_LAST.lower()),
                    limit=request.limit,
                )
                items.extend(page.objects)
                request = pager.after(page)
            except TaxiiPagingError as refused:
                code = (
                    BrokerRefusal.TOO_MANY_PAGES
                    if refused.code is TaxiiPagingRefusal.TOO_MANY_PAGES
                    else BrokerRefusal.ENVELOPE_INVALID
                )
                raise BrokerResponseError(
                    broker.connector_id, spec.name, code, refused.code.value
                ) from None
        return Collected(items=items, truncated=False, pages=pager.pages, cursor=pager.cursor)

    def _unwrap(self, spec: RequestSpec, envelope: Envelope, body: JsonValue) -> Page:
        try:
            return unwrap(envelope, body)
        except PagingRefused as refused:
            raise BrokerResponseError(
                self._broker.connector_id, spec.name, refused.code, refused.detail
            ) from None

    async def first_page(self, name: str, inputs: Inputs, *, base_path: str) -> Page:
        """One page of a list read (a script's request: it pages itself)."""
        spec = self._broker.request(name)
        envelope = spec.response.envelope if spec.response is not None else None
        inputs = replace(inputs, page_size=self._broker.compiled.limits.page_size)
        body = await self.send(name, inputs, base_path=base_path)
        if envelope is None:
            return Page(items=[], next_link=None, truncated=False, body=body)
        return self._unwrap(spec, envelope, body)


__all__ = [
    "LOG_EVENT",
    "BrokerSession",
    "Collected",
    "RequestBroker",
    "RunMarks",
    "current_run_marks",
    "error_code",
    "redacted_error",
    "run_marks",
    "write_budget",
]
