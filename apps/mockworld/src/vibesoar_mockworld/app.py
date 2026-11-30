"""The mock world's HTTP app: vendor-shaped product routes and the admin API (LV-010).

Every request passes one guard before any routing or validation:

1. ``/healthz`` and ``/readyz`` are the only routes without a token; they carry no world
   data (status words only).
2. Everything else needs a bearer token, decided by the path and the tenant (LR-6):

   - a product's routes on PROD (no ``X-Mock-World-Tenant`` header, or ``prod``) take
     ``<connector id>/api-token`` from the connectors' secrets provider;
   - a product's routes on a TEST tenant take only that tenant's own token for that
     product, made with the tenant and returned once to its creator. A PROD connector
     token, or another tenant's token, opens nothing there;
   - ``/_world/*`` takes ``mock-world/admin-token`` (its own provider over its own file)
     or ``mock-world/scenario-token``, which may only create TEST tenants and inject into
     and delete the tenants it created.

   Tokens are read on each request and compared in constant time; a connector token never
   opens the admin API, and one product's token never opens another product. Unknown paths
   are 404 before any token check, so nothing can be probed. More than one tenant header,
   or an invalid one, is 400.
3. ``POST`` bodies need a ``Content-Length`` within ``max_body_bytes``.
4. The **scenario-only** routes (CN-022): ``GET /_world/tenants/{id}/digest`` and ``POST
   /_world/{id}/faults`` take the scenario token alone, on the tenants it created, never
   PROD. The admin token and every connector token are 403 there.
5. A product request on a TEST tenant with a fault set for that product takes the fault
   (a refusal, a rate limit, an outage, a hang or a malformed body) instead of an answer.
6. The **lakehouse** (LY-030, ``/databricks/*``, ``vibesoar_mockworld.lakehouse``): the
   OAuth token route checks the principal's client secret itself (the dev secrets on PROD,
   the tenant's own on TEST); every other route takes only a live access token that the
   token route issued **for this tenant**. A product token, the admin or scenario token,
   another tenant's access token or an expired one is 401. ``PUT`` bodies are capped at
   ``lakehouse_max_file_bytes``.
7. **Exabeam** (FT-021, ``/exabeam/*``, ``vibesoar_connectors_mock.exabeam``): its OAuth
   token route checks the API key's secret itself (the dev secrets' ``exabeam/api-token``
   on PROD, the tenant's own on TEST, a JSON grant as Exabeam documents it); every other
   route takes only an access token that route issued for this tenant. Exabeam's published
   rate limits hold per client address. Its answers are Exabeam's own shapes and codes.
8. **TAXII 2.1** (AN-031, ``/taxii/*``, ``vibesoar_connectors_mock.taxii``): the standard
   server and the OpenCTI-like one. The module checks the credential itself (Bearer or
   Basic; the reader's or the writer's secret: the dev secrets' ``taxii-cti/api-token`` and
   ``taxii-cti-publish/api-token`` on PROD, the tenant's own ``taxii-cti`` and
   ``taxii-cti-publish`` tokens on TEST). The tenant header, the body limit and a TEST
   tenant's faults are checked here, answered as TAXII errors. A deleted tenant or a PROD
   reset starts its TAXII content afresh.

The products' own shapes (Defender XDR's Graph alerts, Defender for Endpoint's machines
and isolation) and the per-tenant native switch are ``vibesoar_mockworld.native``
(CN-031); they pass the same guard.

Logs are structured and name the product, method, status and duration only: no paths with
parameters, no query strings, no payloads, no tokens (NFR-15).
"""

import asyncio
import hmac
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated
from urllib.parse import urlencode

import structlog
from fastapi import Body, FastAPI, Header, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    InvalidParamsError,
    PermanentConnectorError,
    RateLimitedError,
    SecretNotFoundError,
    SecretsProvider,
)
from vibesoar_connectors_mock import MockConnector, taxii
from vibesoar_connectors_mock.exabeam import EXABEAM_ID, ExabeamService, is_exabeam, token_tenant
from vibesoar_connectors_mock.remote.admin import FaultRequest, FaultSet
from vibesoar_connectors_mock.remote.wire import (
    ACTION_ID_PATTERN,
    ADMIN_TOKEN_REF,
    DATABRICKS,
    LAKEHOUSE_CREDENTIALS,
    LAKEHOUSE_PROFILES,
    MAX_PAGE_SIZE,
    MDE_MACHINE_ID_PATTERN,
    OAUTH_PRODUCTS,
    ODATA,
    PROD_TENANT,
    PROFILES,
    QUERY_KIND_PATTERN,
    SCENARIO_TOKEN_REF,
    TENANT_HEADER,
    TENANT_PATTERN,
    TRUNCATED_ANNOTATION,
    ActionRequest,
    InjectRequest,
    InjectResult,
    MdeIsolateRequest,
    NativeSet,
    PlanterList,
    PlantRequest,
    PlantResult,
    ProductProfile,
    ResetRequest,
    TenantCreate,
    TenantInfo,
    TenantList,
    entity_record,
    event_record,
    token_ref,
    valid_tenant,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld import native, planting
from vibesoar_mockworld.digest import world_digest
from vibesoar_mockworld.lakehouse import PRINCIPAL_STATE, add_lakehouse, dbx_error, is_lakehouse
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import Fault, Owner, TenantLimitError, World, Worlds, build_world

log = structlog.get_logger("vibesoar_mockworld")

PROBES = frozenset({"/healthz", "/readyz"})
ADMIN_PREFIX = "/_world/"
_STATUS_IN_MESSAGE = re.compile(r"HTTP (\d{3})")
_SCENARIO_ONLY: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^/_world/tenants/(?P<tenant>[^/]+)/digest$")),
    ("POST", re.compile(r"^/_world/(?P<tenant>[^/]+)/faults$")),
)
"""Routes of the scenario credential alone (CN-022): the admin token is refused there."""
_SCENARIO_ROUTES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("POST", re.compile(r"^/_world/tenants$")),
    ("DELETE", re.compile(r"^/_world/tenants/(?P<tenant>[^/]+)$")),
    ("POST", re.compile(r"^/_world/(?P<tenant>[^/]+)/inject$")),
    ("GET", re.compile(r"^/_world/(?P<tenant>[^/]+)/lakehouse$")),
    ("POST", re.compile(r"^/_world/(?P<tenant>[^/]+)/lakehouse/faults$")),
    ("POST", re.compile(r"^/_world/(?P<tenant>[^/]+)/lakehouse/jobs/[^/]+/run$")),
    ("POST", re.compile(r"^/_world/(?P<tenant>[^/]+)/native$")),
    *_SCENARIO_ONLY,
)
"""All the scenario credential may call, and never on PROD."""
MALFORMED_BODY = b'[{"@knots.fault": "malformed"}]'
"""A 200 answer of no product's shape: a JSON list where every product sends an object."""

Tenant = Annotated[str, Header(alias=TENANT_HEADER, pattern=TENANT_PATTERN)]
Skip = Annotated[int, Query(ge=0, le=1_000_000)]
Top = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)]
ODataFilter = Annotated[str | None, Query(alias="$filter", min_length=1, max_length=500)]
ODataOrderBy = Annotated[str | None, Query(alias="$orderby", min_length=1, max_length=100)]
ODataTop = Annotated[int | None, Query(alias="$top", ge=1, le=MAX_PAGE_SIZE)]
ODataSkipToken = Annotated[str | None, Query(alias="$skiptoken", min_length=1, max_length=60)]
XDR_SOURCE = "defender-xdr"
MDE = "defender-endpoint"


class WorldError(Exception):
    """An error answered in the products' shape: ``{"error": {"code", "message"}}``."""

    def __init__(
        self, status: int, code: str, message: str, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message[:1000]
        self.headers = headers or {}

    def response(self) -> JSONResponse:
        return _error(self.status, self.code, self.message, self.headers)


def _error(
    status: int, code: str, message: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": code, "message": message}}, status_code=status, headers=headers
    )


def _mapped(error: ConnectorError) -> WorldError:
    """The HTTP answer a product gives for what the in-process mock raised."""
    message = str(error)
    found = _STATUS_IN_MESSAGE.search(message)
    status = int(found.group(1)) if found else None
    if isinstance(error, RateLimitedError):
        retry = error.retry_after_seconds
        headers = {"Retry-After": f"{retry:g}"} if retry is not None else {}
        return WorldError(429, "too_many_requests", message, headers)
    if isinstance(error, ConnectorTimeoutError):
        return WorldError(504, "gateway_timeout", message)
    if isinstance(error, ConnectorUnavailableError):
        return WorldError(500 if status == 500 else 503, "unavailable", message)
    if isinstance(error, PermanentConnectorError):
        code = status if status is not None and 400 <= status < 500 else 400
        return WorldError(code, "refused", message)
    return WorldError(502, "bad_gateway", type(error).__name__)


async def _call[T](awaitable: Awaitable[T]) -> T:
    try:
        return await awaitable
    except ConnectorError as error:
        raise _mapped(error) from None


@dataclass
class AppState:
    settings: MockWorldSettings
    worlds: Worlds
    secrets: SecretsProvider
    """The connectors' tokens (PROD) and the scenario token."""
    admin_secrets: SecretsProvider
    """The admin token only, from a file of its own."""
    refs: tuple[tuple[str, str], ...]
    """(path prefix, token reference), longest prefix first."""
    exabeam: ExabeamService | None = None
    """Every tenant's Exabeam (FT-021); set by ``create_app``."""
    taxii_service: taxii.TaxiiService | None = None
    """Every tenant's TAXII servers (AN-031); set by ``create_app``."""

    def ref_for(self, path: str) -> str | None:
        for prefix, ref in self.refs:
            if path.startswith(prefix):
                return ref
        return None

    def product_of(self, path: str) -> str:
        if path.startswith(ADMIN_PREFIX):
            return "admin"
        if is_exabeam(path):
            return EXABEAM_ID
        if taxii.is_taxii(path):
            return taxii.TAXII_ID
        ref = self.ref_for(path)
        return ref.removesuffix("/api-token") if ref is not None else "none"

    async def authorized(
        self, request: Request, ref: str, tenant: str, provider: SecretsProvider | None = None
    ) -> bool:
        """``ref`` on ``tenant``: PROD and the admin API check the secrets provider, a TEST
        tenant only its own token for the product."""
        presented = _bearer(request)
        if presented is None:
            return False
        if tenant != PROD_TENANT:
            world = self.worlds.peek(tenant)
            expected = world.tokens.get(ref.removesuffix("/api-token")) if world else None
            return expected is not None and _same(presented, expected)
        try:
            value = (await (provider or self.secrets).get(ref)).get_secret_value()
        except SecretNotFoundError:
            log.warning("token_not_configured", ref=ref)
            return False
        return _same(presented, value)

    async def admin_role(self, request: Request) -> Owner | None:
        """``admin`` (the admin token), ``scenario`` (the scenario token) or ``None``."""
        if await self.authorized(request, ADMIN_TOKEN_REF, PROD_TENANT, self.admin_secrets):
            return "admin"
        if await self.authorized(request, SCENARIO_TOKEN_REF, PROD_TENANT):
            return "scenario"
        return None

    async def connector_token(self, request: Request) -> bool:
        """Whether the bearer token is a product token: PROD's or any TEST tenant's."""
        presented = _bearer(request)
        if presented is None:
            return False
        for world in self.worlds.all():
            if any(_same(presented, token) for token in world.tokens.values()):
                return True
            if world.lakehouse.has_token(presented):
                return True
        products = (
            {profile.connector_id for profile in PROFILES}
            | LAKEHOUSE_CREDENTIALS
            | taxii.CREDENTIALS
        )
        for product in sorted(products):
            try:
                value = (await self.secrets.get(token_ref(product))).get_secret_value()
            except SecretNotFoundError:
                continue
            if _same(presented, value):
                return True
        return False

    def world(self, tenant_id: str) -> World:
        try:
            return self.worlds.get(tenant_id)
        except KeyError:
            raise WorldError(404, "tenant_not_found", "unknown tenant") from None


def _bearer(request: Request) -> str | None:
    scheme, _, presented = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        return None
    return presented.strip()


def _same(presented: str, expected: str) -> bool:
    return hmac.compare_digest(presented.encode(), expected.encode())


def _tenant_header(request: Request) -> str | None:
    """The tenant of a product request; ``None`` when the header is repeated or invalid."""
    values = request.headers.getlist(TENANT_HEADER)
    if len(values) > 1:
        return None
    tenant = values[0] if values else PROD_TENANT
    return tenant if valid_tenant(tenant) else None


def _scenario_may(method: str, path: str) -> bool:
    for allowed, pattern in _SCENARIO_ROUTES:
        found = pattern.fullmatch(path)
        if method == allowed and found is not None:
            tenant = found.groupdict().get("tenant")
            return tenant is None or (tenant != PROD_TENANT and tenant != "tenants")
    return False


def _scenario_only(method: str, path: str) -> bool:
    return any(method == m and p.fullmatch(path) for m, p in _SCENARIO_ONLY)


def _fault_response(fault: Fault) -> Response:
    if fault.mode == "refused":
        return _error(400, "bad_request", "HTTP 400 Bad Request: fault injected")
    if fault.mode == "rate_limited":
        return _error(429, "too_many_requests", "fault injected", {"Retry-After": "1"})
    if fault.mode == "unavailable":
        return _error(503, "unavailable", "fault injected")
    if fault.mode == "timeout":
        return _error(504, "gateway_timeout", "fault injected")
    return Response(MALFORMED_BODY, status_code=200, media_type="application/json")


def _role(request: Request) -> Owner:
    role: Owner = getattr(request.state, "world_role", "scenario")
    return role


def _prefixes() -> tuple[tuple[str, str], ...]:
    pairs = [(f"{p.base}/", token_ref(p.connector_id)) for p in PROFILES]
    pairs += [(f"{p.base}/", token_ref(p.connector_id)) for p in LAKEHOUSE_PROFILES]
    pairs.append((ADMIN_PREFIX, ADMIN_TOKEN_REF))
    return tuple(sorted(pairs, key=lambda pair: len(pair[0]), reverse=True))


def _unauthorized() -> JSONResponse:
    return _error(
        401,
        "unauthorized",
        "a valid bearer token is required",
        {"WWW-Authenticate": 'Bearer realm="mock-world"'},
    )


CallNext = Callable[[Request], Awaitable[Response]]
Middleware = Callable[[Request, CallNext], Awaitable[Response]]


def _guard(state: AppState) -> Middleware:
    async def guard(request: Request, call_next: CallNext) -> Response:
        started = time.perf_counter()
        path = request.url.path
        response: Response = _error(500, "internal_error", "internal error")
        try:
            if path in PROBES:
                response = await call_next(request)
                return response
            if is_exabeam(path) and state.exabeam is not None:
                response = await _exabeam(state, state.exabeam, request)
                return response
            if taxii.is_taxii(path) and state.taxii_service is not None:
                response = await _taxii(state, state.taxii_service, request)
                return response
            ref = state.ref_for(path)
            if ref is None:
                response = _error(404, "not_found", "no such resource")
            elif path.startswith(ADMIN_PREFIX):
                role = await state.admin_role(request)
                only = _scenario_only(request.method, path)
                if role is None and only and await state.connector_token(request):
                    response = _error(403, "forbidden", "not allowed for this credential")
                elif role is None:
                    response = _unauthorized()
                elif role == "admin" and only:
                    response = _error(403, "forbidden", "the scenario credential only")
                elif role == "scenario" and not _scenario_may(request.method, path):
                    response = _error(403, "forbidden", "not allowed for this credential")
                elif request.method == "POST" and (problem := _body_problem(request, state)):
                    response = problem
                else:
                    request.state.world_role = role
                    response = await call_next(request)
            elif is_lakehouse(path):
                response = await _lakehouse_guard(state, request, call_next, ref)
            elif (tenant := _tenant_header(request)) is None:
                response = _error(400, "bad_request", "invalid tenant header")
            elif not await state.authorized(request, ref, tenant):
                response = _unauthorized()
            elif request.method == "POST" and (problem := _body_problem(request, state)):
                response = problem
            elif (fault := _fault_for(state, tenant, ref)) is not None:
                if fault.mode == "timeout":
                    await asyncio.sleep(fault.hang_seconds)
                response = _fault_response(fault)
            else:
                response = await call_next(request)
            return response
        finally:
            tenant = request.headers.get(TENANT_HEADER, PROD_TENANT)
            log.info(
                "request",
                product=state.product_of(path) if path not in PROBES else "probe",
                method=request.method,
                status=response.status_code,
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
                tenant=tenant if re.fullmatch(TENANT_PATTERN, tenant) else "invalid",
            )

    return guard


async def _exabeam(state: AppState, exabeam: ExabeamService, request: Request) -> Response:
    """Exabeam's routes (item 7 of the module docstring): the body limit, one tenant header
    and a TEST tenant's fault here, the throttle, the credential and the route in the
    model."""
    tenant = token_tenant(request.url.path) or _tenant_header(request)
    if tenant is None:
        return _error(400, "bad_request", "invalid tenant header")
    if request.method == "POST" and (problem := _body_problem(request, state)) is not None:
        return problem
    if (fault := _fault_for(state, tenant, token_ref(EXABEAM_ID))) is not None:
        if fault.mode == "timeout":
            await asyncio.sleep(fault.hang_seconds)
        return _fault_response(fault)
    body = await request.body()
    answer = await exabeam.handle(
        request.method,
        request.url.path,
        dict(request.headers),
        body,
        client=request.client.host if request.client is not None else "unknown",
        query=dict(request.query_params),
    )
    return JSONResponse(answer.body, status_code=answer.status, headers=dict(answer.headers))


async def _taxii(state: AppState, service: taxii.TaxiiService, request: Request) -> Response:
    """The TAXII servers (item 8 of the module docstring): one tenant header, the body limit
    and a TEST tenant's fault here, as TAXII errors; the credential and the route in the
    module. A tenant that is gone or expired leaves nothing of its TAXII content behind."""
    path = request.url.path
    tenant = _tenant_header(request)
    answer: taxii.Answer
    if tenant is None:
        answer = taxii.error(taxii.layout_of(path), 400, "invalid tenant header", "BAD_REQUEST")
    else:
        if state.worlds.peek(tenant) is None:
            service.drop(tenant)
        declared = request.headers.get("content-length")
        limit = min(state.settings.max_body_bytes, taxii.MAX_CONTENT_LENGTH)
        if request.method == "POST" and (declared is None or not declared.isdigit()):
            answer = taxii.error(taxii.layout_of(path), 411, "Length Required", "LENGTH_REQUIRED")
        elif request.method == "POST" and int(declared or "0") > limit:
            answer = taxii.error(
                taxii.layout_of(path), 413, "the envelope is too large", "TOO_LARGE"
            )
        elif (
            fault := _fault_for(state, tenant, token_ref(taxii.TAXII_ID))
            or _fault_for(state, tenant, token_ref(taxii.WRITER_CREDENTIAL))
        ) is not None:
            if fault.mode == "timeout":
                await asyncio.sleep(fault.hang_seconds)
            answer = taxii.fault(path, fault.mode)
        else:
            answer = await service.handle(
                request.method,
                path,
                dict(request.headers),
                await request.body(),
                query=request.query_params.multi_items(),
            )
    return Response(
        answer.content(),
        status_code=answer.status,
        headers=dict(answer.headers),
        media_type=answer.media_type,
    )


async def _lakehouse_guard(
    state: AppState, request: Request, call_next: CallNext, ref: str
) -> Response:
    """The lakehouse's checks (item 6 of the module docstring), before any routing. No
    credential of an unknown tenant is valid."""
    tenant = _tenant_header(request)
    if tenant is None:
        return _error(400, "bad_request", "invalid tenant header")
    path = request.url.path
    token_route = path == DATABRICKS.token_path
    if path.startswith(f"{DATABRICKS.base}/oidc/tenants/"):
        scoped = DATABRICKS.token_tenant(path)
        if scoped is None or (TENANT_HEADER in request.headers and scoped != tenant):
            return _error(400, "bad_request", "invalid tenant")
        tenant, token_route = scoped, True
    world = state.worlds.peek(tenant)
    if world is None:
        return _unauthorized()
    if world.lakehouse.faults.unavailable:
        return dbx_error(503, "TEMPORARILY_UNAVAILABLE", "the workspace is unavailable")
    if not token_route:
        presented = _bearer(request)
        principal = world.lakehouse.principal_of(presented) if presented is not None else None
        if principal is None:
            return _unauthorized()
        setattr(request.state, PRINCIPAL_STATE, principal)
    if request.method in {"POST", "PUT"}:
        limit = state.settings.lakehouse_max_file_bytes if request.method == "PUT" else None
        if (problem := _body_problem(request, state, limit)) is not None:
            return problem
    if (fault := _fault_for(state, tenant, ref)) is not None:
        if fault.mode == "timeout":
            await asyncio.sleep(fault.hang_seconds)
        return _fault_response(fault)
    return await call_next(request)


def _fault_for(state: AppState, tenant: str, ref: str) -> Fault | None:
    """The fault a TEST tenant's product takes on this answer (never on PROD)."""
    if tenant == PROD_TENANT:
        return None
    world = state.worlds.peek(tenant)
    if world is None:
        return None
    return world.take_fault(ref.removesuffix("/api-token"))


def _body_problem(
    request: Request, state: AppState, limit: int | None = None
) -> JSONResponse | None:
    declared = request.headers.get("content-length")
    if declared is None or not declared.isdigit():
        return _error(411, "length_required", "a Content-Length is required")
    limit = limit if limit is not None else state.settings.max_body_bytes
    if int(declared) > limit:
        return _error(413, "too_large", f"bodies are limited to {limit} bytes")
    return None


def _validation_message(error: RequestValidationError) -> str:
    parts = [
        f"{'.'.join(str(p) for p in item.get('loc', ())) or '<root>'}: {item.get('msg', '')}"
        for item in error.errors()
    ]
    return f"HTTP 400 Bad Request: {'; '.join(parts)}"[:500]


def _mock_of(profile: ProductProfile, world: World) -> MockConnector:
    if profile.role == "connector":
        return world.suite.get(profile.connector_id)
    return world.sources.get(profile.connector_id)


def _next_link(path: str, params: dict[str, str]) -> str:
    return f"{path}?{urlencode(params)}"


def _missing_since() -> RequestValidationError:
    """What FastAPI answers for an annotated listing without ``since``."""
    return RequestValidationError(
        [{"type": "missing", "loc": ("query", "since"), "msg": "Field required", "input": None}]
    )


def _graph_error(error: native.GraphQueryError) -> WorldError:
    return WorldError(400, "bad_request", f"HTTP 400 Bad Request: {error}")


def _add_product(app: FastAPI, state: AppState, profile: ProductProfile) -> None:
    page_cap = state.settings.page_size

    async def health(tenant: Tenant = PROD_TENANT) -> JSONResponse:
        mock = _mock_of(profile, state.world(tenant))
        report = await _call(mock.health())
        return JSONResponse(report.model_dump(mode="json"))

    async def events(
        since: Annotated[datetime, Query()],
        until: Annotated[AwareDatetime | None, Query()] = None,
        skip: Skip = 0,
        top: Top = MAX_PAGE_SIZE,
        tenant: Tenant = PROD_TENANT,
    ) -> JSONResponse:
        mock = _mock_of(profile, state.world(tenant))
        return await annotated_events(mock, since, until, skip, top)

    async def annotated_events(
        mock: MockConnector,
        since: datetime,
        until: AwareDatetime | None,
        skip: int,
        top: int,
    ) -> JSONResponse:
        found = await _call(mock.fetch_events(since))
        if until is not None:
            found = [event for event in found if event.occurred_at <= until]
        size = min(top, page_cap)
        page = found[skip : skip + size]
        link = None
        if skip + size < len(found):
            bound = until if until is not None else found[-1].occurred_at
            link = _next_link(
                profile.events_path,
                {
                    "since": since.isoformat(),
                    "until": bound.isoformat(),
                    "skip": str(skip + size),
                    "top": str(size),
                },
            )
        records = [event_record(event) for event in page]
        return JSONResponse(profile.events.envelope.wrap(records, link))

    async def xdr_alerts(
        since: Annotated[datetime | None, Query()] = None,
        until: Annotated[AwareDatetime | None, Query()] = None,
        skip: Skip = 0,
        top: Top = MAX_PAGE_SIZE,
        filter_: ODataFilter = None,
        orderby: ODataOrderBy = None,
        odata_top: ODataTop = None,
        skiptoken: ODataSkipToken = None,
        tenant: Tenant = PROD_TENANT,
    ) -> JSONResponse:
        """Defender XDR's alerts: Graph's own shape for a request with an OData option,
        else the annotated one (a native tenant's carries the Graph alerts, CN-031)."""
        world = state.world(tenant)
        mock = _mock_of(profile, world)
        if any(o is not None for o in (filter_, orderby, odata_top, skiptoken)):
            return await graph_alerts(mock, filter_, orderby, odata_top, skiptoken)
        if since is None:
            raise _missing_since()
        if XDR_SOURCE not in world.native:
            return await annotated_events(mock, since, until, skip, top)
        found = await _call(native.alerts_since(mock, since, until))
        size = min(top, page_cap)
        page = found[skip : skip + size]
        link = None
        if skip + size < len(found):
            bound = until if until is not None else found[-1].at
            link = _next_link(
                profile.events_path,
                {
                    "since": since.isoformat(),
                    "until": bound.isoformat(),
                    "skip": str(skip + size),
                    "top": str(size),
                },
            )
        records = [alert.annotated() for alert in page]
        return JSONResponse(profile.events.envelope.wrap(records, link))

    async def graph_alerts(
        mock: MockConnector,
        filter_: str | None,
        orderby: str | None,
        odata_top: int | None,
        skiptoken: str | None,
    ) -> JSONResponse:
        try:
            listing = native.alerts_listing(
                filter_, orderby, odata_top, skiptoken, page_cap=page_cap
            )
        except native.GraphQueryError as error:
            raise _graph_error(error) from None
        found = await _call(native.alerts_since(mock, listing.since, listing.until))
        page = found[listing.skip : listing.skip + listing.top]
        link = None
        if listing.skip + listing.top < len(found):
            bound = listing.until if listing.until is not None else found[-1].at
            options = {"$filter": filter_ or ""}
            if orderby is not None:
                options["$orderby"] = orderby
            options["$top"] = str(listing.top)
            options["$skiptoken"] = native.skiptoken(listing.skip + listing.top, bound)
            link = _next_link(profile.events_path, options)
        return JSONResponse(ODATA.wrap([alert.record for alert in page], link))

    async def inventory(
        skip: Skip = 0, top: Top = MAX_PAGE_SIZE, tenant: Tenant = PROD_TENANT
    ) -> JSONResponse:
        mock = _mock_of(profile, state.world(tenant))
        found = await _call(mock.fetch_inventory())
        size = min(top, page_cap)
        page = found[skip : skip + size]
        link = None
        if skip + size < len(found):
            link = _next_link(profile.inventory_path, {"skip": str(skip + size), "top": str(size)})
        records = [entity_record(item) for item in page]
        return JSONResponse(profile.inventory.envelope.wrap(records, link))

    async def mde_machines(
        skip: Skip = 0,
        top: Top = MAX_PAGE_SIZE,
        filter_: ODataFilter = None,
        odata_top: ODataTop = None,
        tenant: Tenant = PROD_TENANT,
    ) -> JSONResponse:
        """Defender for Endpoint's machines: by name with ``$filter`` (the product's own
        records), else the annotated inventory (CN-031). The mock never has a second page of
        one name."""
        if filter_ is None and odata_top is None:
            return await inventory(skip, top, tenant)
        mock = _mock_of(profile, state.world(tenant))
        try:
            name = native.machine_name(filter_)
        except native.GraphQueryError as error:
            raise _graph_error(error) from None
        found = await _call(native.machines(mock, name))
        size = min(odata_top or page_cap, page_cap)
        link = None
        if len(found) > size:
            link = _next_link(profile.inventory_path, {"$filter": filter_ or "", "$top": str(size)})
        return JSONResponse(ODATA.wrap(found[:size], link))

    async def mde_isolate(
        machine_id: Annotated[str, Path(pattern=MDE_MACHINE_ID_PATTERN)],
        request: MdeIsolateRequest,
        tenant: Tenant = PROD_TENANT,
    ) -> JSONResponse:
        """Defender for Endpoint's isolation of one machine, on the same mock (CN-031)."""
        mock = _mock_of(profile, state.world(tenant))
        action = await _call(native.isolate(mock, machine_id, request))
        if action is None:
            raise WorldError(404, "not_found", "HTTP 404 Not Found: machine not found")
        return JSONResponse(action, status_code=201)

    async def query(
        kind: Annotated[str, Path(pattern=QUERY_KIND_PATTERN)],
        params: Annotated[dict[str, JsonValue], Body()],
        tenant: Tenant = PROD_TENANT,
    ) -> JSONResponse:
        mock = _mock_of(profile, state.world(tenant))
        result = await _call(mock.query(kind, params))
        body = profile.query.wrap(result.items, None, {TRUNCATED_ANNOTATION: result.truncated})
        return JSONResponse(body)

    async def action(
        action_id: Annotated[str, Path(pattern=ACTION_ID_PATTERN, max_length=100)],
        request: ActionRequest,
        idempotency_key: Annotated[str, Header(alias="Idempotency-Key", max_length=200)] = "",
        tenant: Tenant = PROD_TENANT,
    ) -> JSONResponse:
        """An unknown action or a wrong parameters model reaches the mock with empty
        parameters: the mock refuses it itself."""
        mock = _mock_of(profile, state.world(tenant))
        specs = {spec.id: spec for spec in (await mock.describe()).actions}
        spec = specs.get(action_id)
        params = ActionParams()
        if spec is not None and request.parameters_type == spec.params_model.__name__:
            try:
                params = spec.parse_params(request.parameters)
            except InvalidParamsError as error:
                raise WorldError(400, "bad_request", f"HTTP 400 Bad Request: {error}") from None
        result = await _call(
            mock.execute(
                action_id, params, dry_run=request.dry_run, idempotency_key=idempotency_key
            )
        )
        return JSONResponse(result.model_dump(mode="json"))

    app.add_api_route(profile.health_path, health, methods=["GET"])
    xdr = profile.role == "source" and profile.connector_id == XDR_SOURCE
    mde = profile.role == "connector" and profile.connector_id == MDE
    app.add_api_route(profile.events_path, xdr_alerts if xdr else events, methods=["GET"])
    app.add_api_route(profile.inventory_path, mde_machines if mde else inventory, methods=["GET"])
    if profile.role == "connector":
        app.add_api_route(f"{profile.base}/query/{{kind}}", query, methods=["POST"])
        app.add_api_route(f"{profile.base}/actions/{{action_id}}", action, methods=["POST"])
    if mde:
        isolate_path = f"{profile.inventory_path}/{{machine_id}}/isolate"
        app.add_api_route(isolate_path, mde_isolate, methods=["POST"])


def _add_admin(app: FastAPI, state: AppState) -> None:
    async def list_tenants() -> JSONResponse:
        found = TenantList(tenants=[world.info() for world in state.worlds.all()])
        return JSONResponse(found.model_dump(mode="json"))

    def owned(raw: Request, tenant_id: str) -> World:
        """The tenant's world; the scenario credential sees only the tenants it created."""
        world = state.world(tenant_id)
        if _role(raw) != "admin" and (tenant_id == PROD_TENANT or world.owner != "scenario"):
            raise WorldError(404, "tenant_not_found", "unknown tenant")
        return world

    async def create_tenant(raw: Request, request: TenantCreate) -> JSONResponse:
        """The tenant's own tokens go to its creator once (LR-6), and are never listed again."""
        role = _role(raw)
        try:
            world = state.worlds.create(
                request.baseline, request.signals, request.label, owner=role, native=request.native
            )
        except TenantLimitError as error:
            raise WorldError(409, "tenant_limit", str(error)) from None
        log.info("tenant_created", tenant=world.tenant_id, baseline=world.baseline, owner=role)
        body: dict[str, JsonValue] = {**world.info().model_dump(mode="json")}
        body["tokens"] = dict(world.tokens)
        return JSONResponse(body, status_code=201, headers={"Cache-Control": "no-store"})

    async def delete_tenant(
        raw: Request,
        tenant_id: Annotated[str, Path(pattern=TENANT_PATTERN)],
    ) -> Response:
        if _role(raw) != "admin":
            world = state.worlds.peek(tenant_id)
            if world is None:
                return Response(status_code=204)
            owned(raw, tenant_id)
        try:
            removed = state.worlds.delete(tenant_id)
        except ValueError as error:
            raise WorldError(409, "conflict", str(error)) from None
        if removed:
            log.info("tenant_deleted", tenant=tenant_id)
        if state.taxii_service is not None:
            state.taxii_service.drop(tenant_id)
        return Response(status_code=204)

    async def inject(
        raw: Request,
        tenant_id: Annotated[str, Path(pattern=TENANT_PATTERN)],
        request: InjectRequest,
    ) -> JSONResponse:
        """An Exabeam event becomes an alert of the tenant's Exabeam (FT-021)."""
        world = owned(raw, tenant_id)
        targets: list[tuple[str, MockConnector | None]] = []
        for index, event in enumerate(request.events):
            target: tuple[str, MockConnector | None] | None = _inject_target(
                world, event.product, event.target
            )
            if event.product == EXABEAM_ID and state.exabeam is not None:
                target = ("exabeam", None)
            if target is None:
                raise WorldError(422, "unknown_product", f"event {index}: unknown product")
            targets.append(target)
        ids: list[str] = []
        now = datetime.now(UTC)
        for index, (event, (role, mock)) in enumerate(zip(request.events, targets, strict=True)):
            try:
                if role == "exabeam" and state.exabeam is not None:
                    alert_id = event.event_id or f"exabeam-inject-{secrets.token_hex(6)}"
                    tenant = state.exabeam.tenant(tenant_id)
                    ids.append(tenant.inject(alert_id, event.at or now, event.payload))
                    continue
                if mock is None:  # pragma: no cover - only Exabeam has no mock
                    raise WorldError(422, "unknown_product", f"event {index}: unknown product")
                if role == "source":
                    source = world.sources.get(event.product)
                    published = source.publish(
                        event.kind,
                        event.payload,
                        entity_ids=event.entity_ids,
                        at=event.at,
                        event_id=event.event_id,
                    )
                else:
                    published = mock.emit(
                        event.event_id or f"{event.product}-inject-{secrets.token_hex(6)}",
                        event.kind,
                        event.at or now,
                        event.entity_ids,
                        event.payload,
                    )
            except ValueError:
                msg = f"event {index}: the event id exists already; {index} earlier published"
                raise WorldError(409, "conflict", msg) from None
            ids.append(published.id)
        log.info("injected", tenant=tenant_id, events=len(ids))
        result = InjectResult(tenant_id=tenant_id, event_ids=ids)
        return JSONResponse(result.model_dump(mode="json"))

    async def digest(
        raw: Request,
        tenant_id: Annotated[str, Path(pattern=TENANT_PATTERN)],
    ) -> JSONResponse:
        """A hash per object by object id, never a value (CN-022)."""
        world = owned(raw, tenant_id)
        found = await world_digest(world)
        log.info(
            "digest",
            tenant=tenant_id,
            objects=sum(len(p.objects) for p in found.products),
            truncated=found.truncated,
        )
        return JSONResponse(found.model_dump(mode="json"), headers={"Cache-Control": "no-store"})

    async def faults(
        raw: Request,
        tenant_id: Annotated[str, Path(pattern=TENANT_PATTERN)],
        request: FaultRequest,
    ) -> JSONResponse:
        world = owned(raw, tenant_id)
        products = {p.connector_id for p in PROFILES} | {p.connector_id for p in LAKEHOUSE_PROFILES}
        taxii_server_and_writer = {taxii.TAXII_ID, taxii.WRITER_CREDENTIAL}
        if request.product not in products | OAUTH_PRODUCTS | taxii_server_and_writer:
            raise WorldError(422, "unknown_product", "unknown product")
        if request.mode == "none":
            world.faults.pop(request.product, None)
            times = 0
        else:
            world.faults[request.product] = Fault(request.mode, request.times, request.hang_seconds)
            times = request.times
        log.info("fault_set", tenant=tenant_id, product=request.product, mode=request.mode)
        result = FaultSet(
            tenant_id=tenant_id, product=request.product, mode=request.mode, times=times
        )
        return JSONResponse(result.model_dump(mode="json"))

    async def set_native(
        raw: Request,
        tenant_id: Annotated[str, Path(pattern=TENANT_PATTERN)],
        request: NativeSet,
    ) -> JSONResponse:
        """The tenant's native products from now on (CN-031): the admin token on any
        tenant, PROD included; the scenario token on the tenants it created."""
        world = owned(raw, tenant_id)
        world.native = frozenset(request.products)
        log.info("native_set", tenant=tenant_id, products=sorted(world.native))
        return JSONResponse(world.info().model_dump(mode="json"))

    async def plant(request: PlantRequest) -> JSONResponse:
        """A planter bug answers 500 and never takes the world down."""
        try:
            planter = planting.get(request.story_id)
        except KeyError:
            raise WorldError(404, "unknown_story", "no planter for this story") from None
        world = state.world(request.tenant_id)
        try:
            outcome = planter(world.suite, world.sources, request.start)
            if isinstance(outcome, Awaitable):
                await outcome
        except ValueError as error:
            log.warning("plant_conflict", story=request.story_id, error=type(error).__name__)
            raise WorldError(409, "conflict", "the story conflicts with the world") from None
        except Exception as error:
            log.error("plant_failed", story=request.story_id, error=type(error).__name__)
            raise WorldError(500, "planter_failed", type(error).__name__) from None
        log.info("planted", story=request.story_id, tenant=request.tenant_id)
        result = PlantResult(
            story_id=request.story_id, tenant_id=request.tenant_id, start=request.start
        )
        return JSONResponse(result.model_dump(mode="json"))

    async def planters() -> JSONResponse:
        return JSONResponse(PlanterList(planters=planting.names()).model_dump(mode="json"))

    async def reset(request: ResetRequest) -> JSONResponse:
        """PROD afresh, its TAXII content too."""
        settings = state.settings
        world = state.worlds.reset(
            request.baseline or settings.baseline,
            request.signals or settings.signals,
            settings.native if request.native is None else request.native,
        )
        if state.taxii_service is not None:
            state.taxii_service.drop(PROD_TENANT)
        log.info("reset", baseline=world.baseline, signals=world.signals)
        info: TenantInfo = world.info()
        return JSONResponse(info.model_dump(mode="json"))

    app.add_api_route("/_world/tenants", list_tenants, methods=["GET"])
    app.add_api_route("/_world/tenants", create_tenant, methods=["POST"])
    app.add_api_route("/_world/tenants/{tenant_id}", delete_tenant, methods=["DELETE"])
    app.add_api_route("/_world/tenants/{tenant_id}/digest", digest, methods=["GET"])
    app.add_api_route("/_world/{tenant_id}/faults", faults, methods=["POST"])
    app.add_api_route("/_world/plant", plant, methods=["POST"])
    app.add_api_route("/_world/planters", planters, methods=["GET"])
    app.add_api_route("/_world/reset", reset, methods=["POST"])
    app.add_api_route("/_world/{tenant_id}/inject", inject, methods=["POST"])
    app.add_api_route("/_world/{tenant_id}/native", set_native, methods=["POST"])


def _inject_target(
    world: World, product: str, target: str | None
) -> tuple[str, MockConnector] | None:
    if target != "connector" and product in world.sources.ids():
        return "source", world.sources.get(product)
    if target != "source" and product in world.suite.ids():
        return "connector", world.suite.get(product)
    return None


def create_app(
    settings: MockWorldSettings | None = None,
    *,
    secrets_provider: SecretsProvider | None = None,
    admin_secrets: SecretsProvider | None = None,
    worlds: Worlds | None = None,
    load_planters: bool = True,
) -> FastAPI:
    """The app. Tests pass their own ``worlds`` (for example around a suite they hold) and
    both providers: the connectors' one and the admin token's own."""
    settings = settings if settings is not None else MockWorldSettings()
    if (secrets_provider is None) != (admin_secrets is None):
        msg = "pass both secrets providers or neither: the admin token has a file of its own"
        raise ValueError(msg)
    if secrets_provider is None or admin_secrets is None:
        from vibesoar_connector_sdk import DevFileSecretsProvider

        secrets_provider = DevFileSecretsProvider(settings.dev_secrets_file)
        admin_secrets = DevFileSecretsProvider(settings.admin_secrets_file)
    if worlds is None:
        worlds = Worlds(
            build_world(PROD_TENANT, settings.baseline, settings.signals, native=settings.native),
            max_tenants=settings.max_tenants,
            ttl_seconds=settings.tenant_ttl_seconds,
            lakehouse=settings.lakehouse_limits(),
        )
    if load_planters:
        planting.load_entry_points()
    state = AppState(settings, worlds, secrets_provider, admin_secrets, _prefixes())

    async def exabeam_secret(tenant: str) -> str | None:
        """The expected secret of Exabeam's API key: PROD's from the dev secrets, a TEST
        tenant's its own; ``None`` for a tenant that does not exist."""
        if tenant == PROD_TENANT:
            try:
                return (await state.secrets.get(token_ref(EXABEAM_ID))).get_secret_value()
            except SecretNotFoundError:
                return None
        world = state.worlds.peek(tenant)
        return world.tokens.get(EXABEAM_ID) if world is not None else None

    state.exabeam = ExabeamService(exabeam_secret)

    async def taxii_secret(tenant: str, credential: str) -> str | None:
        """The expected secret of a TAXII credential: PROD's from the dev secrets, a TEST
        tenant's its own; ``None`` for a tenant that does not exist."""
        if tenant == PROD_TENANT:
            try:
                return (await state.secrets.get(token_ref(credential))).get_secret_value()
            except SecretNotFoundError:
                return None
        world = state.worlds.peek(tenant)
        return world.tokens.get(credential) if world is not None else None

    state.taxii_service = taxii.TaxiiService(taxii_secret)

    app = FastAPI(title="KNOTS mock world", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.world = state
    app.middleware("http")(_guard(state))

    async def world_error(_request: Request, error: Exception) -> Response:
        if isinstance(error, WorldError):
            return error.response()
        return _error(500, "internal_error", "internal error")

    async def invalid(_request: Request, error: Exception) -> Response:
        if isinstance(error, RequestValidationError):
            return _error(400, "bad_request", _validation_message(error))
        return _error(400, "bad_request", "HTTP 400 Bad Request")

    app.add_exception_handler(WorldError, world_error)
    app.add_exception_handler(RequestValidationError, invalid)

    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def readyz() -> JSONResponse:
        """Not ready when the admin token is also in the connectors' file: every reader of
        that file could reset PROD."""
        try:
            await state.admin_secrets.get(ADMIN_TOKEN_REF)
        except SecretNotFoundError:
            return JSONResponse({"status": "admin_token_missing"}, status_code=503)
        except (ValueError, OSError):
            return JSONResponse({"status": "secrets_unreadable"}, status_code=503)
        try:
            await state.secrets.get(ADMIN_TOKEN_REF)
        except SecretNotFoundError:
            return JSONResponse({"status": "ok"})
        except (ValueError, OSError):
            return JSONResponse({"status": "secrets_unreadable"}, status_code=503)
        return JSONResponse({"status": "admin_token_misplaced"}, status_code=503)

    app.add_api_route("/healthz", healthz, methods=["GET"])
    app.add_api_route("/readyz", readyz, methods=["GET"])
    for profile in PROFILES:
        _add_product(app, state, profile)
    _add_admin(app, state)
    add_lakehouse(app, state.world, state.secrets, _role)
    return app
