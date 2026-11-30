"""The lakehouse routes of the mock world: a Databricks workspace per tenant (LY-030).

Under ``/databricks`` (``vibesoar_connectors_mock.remote.wire.DATABRICKS``), in
Databricks' own shapes, over each tenant's ``DatabricksModel``:

- ``POST /databricks/oidc/v1/token`` (the tenant from ``X-Mock-World-Tenant``) and
  ``POST /databricks/oidc/tenants/{tenant}/v1/token`` (the tenant by path, for KNOTS'
  broker, which sends no custom header on a token request and refuses a token URL with a
  query): OAuth M2M, the client credentials grant
  (``client_secret_post`` as KNOTS' broker sends it, or HTTP Basic). The client id names
  the principal (``sp-knots-shipper``, ``sp-knots-hunter``); its secret is checked against
  the dev secrets on each request (``<credential>/api-token``) on PROD and against the
  tenant's own on a TEST tenant. The answer is a bearer token for that tenant only, valid
  for an hour.
- ``PUT``, ``GET`` and ``HEAD /databricks/api/2.0/fs/files/Volumes/<catalog>/<schema>/
  <volume>/<path>`` and ``GET /databricks/api/2.0/fs/directories/...``: the Files API.
- ``POST /databricks/api/2.0/sql/statements``, ``GET .../{id}``, ``GET .../{id}/result/
  chunks/{index}`` and ``POST .../{id}/cancel``: the Statement Execution API, registered
  statements only, ``INLINE`` and ``JSON_ARRAY`` only.

Every route but the token route needs a live access token of the tenant, checked by the
app's guard (``app._lakehouse_guard``) before routing; the guard hands the principal on.
Errors are ``{"error_code", "message"}`` without a value of the request.

The **admin routes** (the admin token on any tenant, the scenario token on the TEST tenants
it created): ``GET /_world/{tenant}/lakehouse`` (counts), ``POST /_world/{tenant}/lakehouse
/faults`` (the fault switch) and ``POST /_world/{tenant}/lakehouse/jobs/{job}/run``.
The admin token reaches PROD here, unlike the product faults: the lakehouse's faults
change the lakehouse's own data, which is what an isolated stack's reconciliation
(LY-031) must catch, and the admin token may reset PROD anyway.
"""

import base64
import binascii
import hmac
from collections.abc import Callable
from datetime import UTC
from email.utils import format_datetime
from typing import Annotated, Final
from urllib.parse import parse_qs

import structlog
from fastapi import FastAPI, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from vibesoar_connector_sdk import SecretNotFoundError, SecretsProvider
from vibesoar_connectors_mock.databricks import (
    INGEST_JOB,
    DatabricksModel,
    JobReport,
    LakehouseError,
    StoredStatement,
)
from vibesoar_connectors_mock.remote.wire import (
    DATABRICKS,
    LAKEHOUSE_CATALOGS,
    LAKEHOUSE_SCOPE,
    LAKEHOUSE_TOKEN_LIFETIME_SECONDS,
    PROD_TENANT,
    TENANT_HEADER,
    TENANT_PATTERN,
    LakehouseCatalogStatus,
    LakehouseFaultRequest,
    LakehouseFaultSet,
    LakehouseJob,
    LakehouseJobRun,
    LakehouseJobRunRequest,
    LakehouseStatus,
    StatementRequest,
    token_ref,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld.world import Owner, World

log = structlog.get_logger("vibesoar_mockworld")

PREFIX: Final = f"{DATABRICKS.base}/"
PRINCIPAL_STATE: Final = "lakehouse_principal"
MAX_PAGE: Final = 1000
FILE_STATES: Final = ("waiting", "loaded", "failed", "skipped", "dropped")

WorldOf = Callable[[str], World]
TenantId = Annotated[str, Path(pattern=TENANT_PATTERN)]


def is_lakehouse(path: str) -> bool:
    return path.startswith(PREFIX)


def dbx_error(status: int, code: str, message: str) -> JSONResponse:
    """Databricks' error shape."""
    return JSONResponse({"error_code": code, "message": message}, status_code=status)


def _oauth_error(status: int, error: str) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if status == 401:
        headers["WWW-Authenticate"] = 'Bearer realm="mock-world"'
    return JSONResponse(
        {"error": error, "error_description": error.replace("_", " ")},
        status_code=status,
        headers=headers,
    )


def _principal(request: Request) -> str:
    """The guard always sets the principal; without one, fail closed."""
    principal = getattr(request.state, PRINCIPAL_STATE, None)
    if not isinstance(principal, str):
        raise LakehouseError(401, "UNAUTHENTICATED", "a valid access token is required")
    return principal


def _tenant(request: Request) -> str:
    return request.headers.get(TENANT_HEADER, PROD_TENANT)


def _validation_message(error: ValidationError, fields: frozenset[str]) -> str:
    """Which fields are wrong, never what they hold (an unknown field is not named)."""
    parts = []
    for item in error.errors(include_input=False, include_url=False):
        loc = item.get("loc", ())
        head = str(loc[0]) if loc else "<root>"
        parts.append(
            f"{head}: {item.get('type', 'invalid')}" if head in fields else "unknown field"
        )
    return f"invalid request: {'; '.join(sorted(set(parts)))}"[:500]


async def _form(request: Request) -> dict[str, str] | None:
    """The form fields (``None`` when a field is repeated or the body is not a form)."""
    if not request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
        return {}
    try:
        form = parse_qs((await request.body()).decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None
    if any(len(values) != 1 for values in form.values()):
        return None
    return {key: values[0] for key, values in form.items()}


def _client(request: Request, fields: dict[str, str]) -> tuple[str, str] | None:
    """The client id and secret: ``client_secret_post`` (what the broker sends) or HTTP
    Basic; ``None`` when neither is complete."""
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "basic":
        try:
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
        client_id, _, secret = decoded.partition(":")
    else:
        client_id, secret = fields.get("client_id", ""), fields.get("client_secret", "")
    return (client_id, secret) if client_id and secret else None


async def client_credentials(request: Request, world: World, secrets: SecretsProvider) -> Response:
    """The token route's work: the client authenticated first (401 ``invalid_client``),
    then the grant (400), then a token of this tenant."""
    fields = await _form(request)
    if fields is None:
        return _oauth_error(400, "invalid_request")
    client = _client(request, fields)
    principal = DATABRICKS.principal(client[0]) if client is not None else None
    if client is None or principal is None:
        return _oauth_error(401, "invalid_client")
    if world.tenant_id == PROD_TENANT:
        try:
            expected: str | None = (
                await secrets.get(token_ref(principal.credential))
            ).get_secret_value()
        except SecretNotFoundError:
            log.warning("token_not_configured", ref=token_ref(principal.credential))
            expected = None
    else:
        expected = world.tokens.get(principal.credential)
    if expected is None or not _same(client[1], expected):
        return _oauth_error(401, "invalid_client")
    if fields.get("grant_type") != "client_credentials":
        return _oauth_error(400, "unsupported_grant_type")
    if fields.get("scope", LAKEHOUSE_SCOPE) != LAKEHOUSE_SCOPE:
        return _oauth_error(400, "invalid_scope")
    token = world.lakehouse.issue_token(principal.client_id)
    log.info("lakehouse_token", tenant=world.tenant_id, principal=principal.client_id)
    return JSONResponse(
        {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": LAKEHOUSE_TOKEN_LIFETIME_SECONDS,
            "scope": LAKEHOUSE_SCOPE,
        },
        headers={"Cache-Control": "no-store"},
    )


def _same(presented: str, expected: str) -> bool:
    return hmac.compare_digest(presented.encode(), expected.encode())


def chunk_body(stored: StoredStatement, index: int) -> dict[str, JsonValue]:
    rows = stored.chunk(index)
    body: dict[str, JsonValue] = {
        "chunk_index": index,
        "row_offset": index * stored.chunk_rows,
        "row_count": len(rows),
        "data_array": [list(row) for row in rows],
    }
    if index + 1 < stored.chunk_count:
        body["next_chunk_index"] = index + 1
        body["next_chunk_internal_link"] = DATABRICKS.chunk_path(stored.statement_id, index + 1)
    return body


def statement_body(stored: StoredStatement) -> dict[str, JsonValue]:
    body: dict[str, JsonValue] = {
        "statement_id": stored.statement_id,
        "status": {"state": stored.state},
    }
    if stored.state != "SUCCEEDED":
        return body
    chunks: list[JsonValue] = []
    for index in range(stored.chunk_count):
        count = len(stored.chunk(index))
        chunks.append(
            {"chunk_index": index, "row_offset": index * stored.chunk_rows, "row_count": count}
        )
    columns: list[JsonValue] = [
        {
            "name": column.name,
            "type_text": column.type_text,
            "type_name": column.type_name,
            "position": position,
        }
        for position, column in enumerate(stored.columns)
    ]
    body["manifest"] = {
        "format": "JSON_ARRAY",
        "schema": {"column_count": len(stored.columns), "columns": columns},
        "total_chunk_count": stored.chunk_count,
        "chunks": chunks,
        "total_row_count": len(stored.rows),
        "truncated": stored.truncated,
    }
    body["result"] = chunk_body(stored, 0)
    return body


def _job_run(tenant_id: str, report: JobReport) -> LakehouseJobRun:
    job: LakehouseJob = "knots-bronze-ingest" if report.job == INGEST_JOB else "knots-retention"
    return LakehouseJobRun(
        tenant_id=tenant_id,
        job=job,
        run_id=report.run_id,
        ran_at=report.ran_at,
        files_loaded=report.files_loaded,
        files_failed=report.files_failed,
        files_skipped=report.files_skipped,
        files_dropped=report.files_dropped,
        files_waiting=report.files_waiting,
        rows_loaded=report.rows_loaded,
        rows_deleted=report.rows_deleted,
        rows_altered=report.rows_altered,
    )


def status(tenant_id: str, model: DatabricksModel) -> LakehouseStatus:
    catalogs: list[LakehouseCatalogStatus] = []
    for catalog in LAKEHOUSE_CATALOGS:
        files = model.files(catalog)
        catalogs.append(
            LakehouseCatalogStatus(
                catalog=catalog,
                files={state: sum(1 for f in files if f.state == state) for state in FILE_STATES},
                volume_bytes=sum(len(f.data) for f in files),
                bronze_events=len(model.events(catalog)),
                silver_signals=len(model.silver(catalog, "signals")),
                silver_entities_daily=len(model.silver(catalog, "entities_daily")),
                shipments=len(model.shipments(catalog)),
            )
        )
    return LakehouseStatus(
        tenant_id=tenant_id,
        catalogs=catalogs,
        next_ingest_at=model.next_ingest_at,
        delay_seconds=model.faults.delay_seconds,
        drop_files=model.faults.drop_files,
        alter_pending=model.faults.alter is not None,
        unavailable=model.faults.unavailable,
    )


def add_lakehouse(
    app: FastAPI,
    world_of: WorldOf,
    secrets: SecretsProvider,
    role_of: Callable[[Request], Owner],
) -> None:
    """The workspace's routes and the lakehouse's admin routes."""
    base = DATABRICKS.base

    async def lakehouse_error(_request: Request, error: Exception) -> Response:
        if isinstance(error, LakehouseError):
            return dbx_error(error.status, error.code, error.message)
        return dbx_error(500, "INTERNAL_ERROR", "internal error")

    app.add_exception_handler(LakehouseError, lakehouse_error)

    def model(request: Request) -> DatabricksModel:
        return world_of(_tenant(request)).lakehouse

    async def token(request: Request) -> Response:
        return await client_credentials(request, world_of(_tenant(request)), secrets)

    async def tenant_token(request: Request, tenant_id: TenantId) -> Response:
        return await client_credentials(request, world_of(tenant_id), secrets)

    async def put_file(
        request: Request,
        file_path: str,
        overwrite: Annotated[bool, Query()] = False,
    ) -> Response:
        data = await request.body()
        model(request).put_file(_principal(request), f"/{file_path}", data, overwrite=overwrite)
        log.info("lakehouse_file_put", tenant=_tenant(request), bytes=len(data))
        return Response(status_code=204)

    async def get_file(request: Request, file_path: str) -> Response:
        found = model(request).get_file(_principal(request), f"/{file_path}")
        headers = {
            "Content-Length": str(len(found.data)),
            "Last-Modified": format_datetime(found.landed_at.astimezone(UTC), usegmt=True),
        }
        if request.method == "HEAD":
            return Response(status_code=200, headers=headers, media_type="application/octet-stream")
        return Response(found.data, headers=headers, media_type="application/octet-stream")

    async def list_directory(
        request: Request,
        dir_path: str,
        page_size: Annotated[int, Query(ge=1, le=MAX_PAGE)] = MAX_PAGE,
        page_token: Annotated[str, Query(pattern=r"^\d{1,9}$")] = "0",  # noqa: S107 - an offset
    ) -> JSONResponse:
        entries = model(request).list_directory(_principal(request), f"/{dir_path}")
        start = int(page_token)
        page = entries[start : start + page_size]
        contents: list[JsonValue] = []
        for entry in page:
            item: dict[str, JsonValue] = {
                "path": entry.path,
                "name": entry.name,
                "is_directory": entry.is_directory,
            }
            if entry.file_size is not None:
                item["file_size"] = entry.file_size
            if entry.last_modified is not None:
                item["last_modified"] = int(entry.last_modified.timestamp() * 1000)
            contents.append(item)
        body: dict[str, JsonValue] = {"contents": contents}
        if start + page_size < len(entries):
            body["next_page_token"] = str(start + page_size)
        return JSONResponse(body)

    async def execute(request: Request) -> JSONResponse:
        try:
            parsed = StatementRequest.model_validate_json(await request.body())
        except ValidationError as error:
            fields = frozenset(StatementRequest.model_fields)
            raise LakehouseError(
                400, "INVALID_PARAMETER_VALUE", _validation_message(error, fields)
            ) from None
        stored = model(request).execute(_principal(request), parsed)
        log.info(
            "lakehouse_statement",
            tenant=_tenant(request),
            principal=stored.principal,
            statement=stored.name,
            rows=len(stored.rows),
            truncated=stored.truncated,
        )
        return JSONResponse(statement_body(stored))

    async def get_statement(
        request: Request, statement_id: Annotated[str, Path(max_length=64)]
    ) -> JSONResponse:
        stored = model(request).statement(_principal(request), statement_id)
        return JSONResponse(statement_body(stored))

    async def get_chunk(
        request: Request,
        statement_id: Annotated[str, Path(max_length=64)],
        chunk_index: Annotated[int, Path(ge=0, le=1_000_000)],
    ) -> JSONResponse:
        stored = model(request).statement(_principal(request), statement_id)
        if stored.state != "SUCCEEDED":
            raise LakehouseError(400, "BAD_REQUEST", "the statement has no result")
        return JSONResponse(chunk_body(stored, chunk_index))

    async def cancel(
        request: Request, statement_id: Annotated[str, Path(max_length=64)]
    ) -> JSONResponse:
        model(request).cancel(_principal(request), statement_id)
        return JSONResponse({})

    files = f"{base}/api/2.0/fs/files/{{file_path:path}}"
    app.add_api_route(DATABRICKS.token_path, token, methods=["POST"])
    app.add_api_route(f"{base}/oidc/tenants/{{tenant_id}}/v1/token", tenant_token, methods=["POST"])
    app.add_api_route(files, put_file, methods=["PUT"])
    app.add_api_route(files, get_file, methods=["GET", "HEAD"])
    app.add_api_route(
        f"{base}/api/2.0/fs/directories/{{dir_path:path}}", list_directory, methods=["GET"]
    )
    for path in (DATABRICKS.statements_path, f"{DATABRICKS.statements_path}/"):
        app.add_api_route(path, execute, methods=["POST"])
    app.add_api_route(
        f"{DATABRICKS.statements_path}/{{statement_id}}", get_statement, methods=["GET"]
    )
    app.add_api_route(
        f"{DATABRICKS.statements_path}/{{statement_id}}/result/chunks/{{chunk_index}}",
        get_chunk,
        methods=["GET"],
    )
    app.add_api_route(
        f"{DATABRICKS.statements_path}/{{statement_id}}/cancel", cancel, methods=["POST"]
    )
    _add_admin(app, world_of, role_of)


def _add_admin(app: FastAPI, world_of: WorldOf, role_of: Callable[[Request], Owner]) -> None:
    def owned(request: Request, tenant_id: str) -> World:
        """The admin token reaches every tenant here; the scenario token only its own."""
        world = world_of(tenant_id)
        if role_of(request) != "admin" and (tenant_id == PROD_TENANT or world.owner != "scenario"):
            raise LakehouseError(404, "RESOURCE_DOES_NOT_EXIST", "unknown tenant")
        return world

    async def body_of(request: Request) -> bytes:
        raw = await request.body()
        return raw if raw.strip() else b"{}"

    async def lakehouse_status(request: Request, tenant_id: TenantId) -> JSONResponse:
        world = owned(request, tenant_id)
        found = status(tenant_id, world.lakehouse)
        return JSONResponse(found.model_dump(mode="json"), headers={"Cache-Control": "no-store"})

    async def faults(request: Request, tenant_id: TenantId) -> JSONResponse:
        world = owned(request, tenant_id)
        try:
            wanted = LakehouseFaultRequest.model_validate_json(await body_of(request))
        except ValidationError as error:
            fields = frozenset(LakehouseFaultRequest.model_fields) | {"rowId", "sourceId"}
            raise LakehouseError(400, "BAD_REQUEST", _validation_message(error, fields)) from None
        outcome = world.lakehouse.set_fault(
            wanted.mode,
            catalog=wanted.catalog,
            seconds=wanted.seconds,
            times=wanted.times,
            row_id=wanted.row_id,
            source_id=wanted.source_id,
        )
        altered = outcome.altered
        log.info(
            "lakehouse_fault_set",
            tenant=tenant_id,
            mode=wanted.mode,
            catalog=wanted.catalog,
            pending=outcome.pending,
        )
        result = LakehouseFaultSet(
            tenant_id=tenant_id,
            mode=wanted.mode,
            catalog=wanted.catalog,
            pending=outcome.pending,
            altered_row_id=altered.row_id if altered else None,
            source_id=altered.source_id if altered else None,
            seal_hour=altered.seal_hour if altered else None,
            sha256_before=altered.sha256_before if altered else None,
            sha256_after=altered.sha256_after if altered else None,
        )
        return JSONResponse(result.model_dump(mode="json"))

    async def run_job(
        request: Request,
        tenant_id: TenantId,
        job: Annotated[str, Path(pattern=r"^knots-(bronze-ingest|retention)$")],
    ) -> JSONResponse:
        world = owned(request, tenant_id)
        try:
            wanted = LakehouseJobRunRequest.model_validate_json(await body_of(request))
        except ValidationError as error:
            fields = frozenset(LakehouseJobRunRequest.model_fields)
            raise LakehouseError(400, "BAD_REQUEST", _validation_message(error, fields)) from None
        lakehouse = world.lakehouse
        run: Callable[[], JobReport] = (
            lakehouse.run_ingest
            if job == INGEST_JOB
            else (lambda: lakehouse.run_retention(wanted.before))
        )
        report = run()
        log.info("lakehouse_job_run", tenant=tenant_id, job=job, rows=report.rows_loaded)
        return JSONResponse(_job_run(tenant_id, report).model_dump(mode="json"))

    app.add_api_route("/_world/{tenant_id}/lakehouse", lakehouse_status, methods=["GET"])
    app.add_api_route("/_world/{tenant_id}/lakehouse/faults", faults, methods=["POST"])
    app.add_api_route("/_world/{tenant_id}/lakehouse/jobs/{job}/run", run_job, methods=["POST"])


__all__ = [
    "PREFIX",
    "PRINCIPAL_STATE",
    "add_lakehouse",
    "chunk_body",
    "client_credentials",
    "dbx_error",
    "is_lakehouse",
    "statement_body",
    "status",
]
