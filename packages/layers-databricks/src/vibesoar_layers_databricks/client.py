"""The two REST APIs the adapter uses, through the instance's broker (LG12): the Files API
upload and the Statement Execution API with ``INLINE`` / ``JSON_ARRAY`` results only.

Every answer is validated (:class:`StatementAnswer`, :class:`ChunkAnswer`) before it is
read; a statement that did not succeed, a truncated result or a result with the wrong
columns is an error with a code (:class:`LakehouseCallError`), never a partial answer.
``EXTERNAL_LINKS`` is never asked for: it would hand out presigned URLs on the storage
host, which the same-origin rule (CG3) refuses.

Nothing here logs a value: the broker logs the connector, the request name, the effect,
the outcome, the duration and a code (CG16).
"""

import asyncio
import time
from collections.abc import Mapping, Sequence
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vibesoar_connector_sdk.broker import BrokerSession, Inputs, RequestBroker
from vibesoar_connector_sdk.errors import InvalidConnectorResponseError
from vibesoar_contracts.base import JsonValue
from vibesoar_layers_databricks.definition import (
    BASE_PATH,
    BRONZE_PUT,
    SILVER_PUT,
    STATEMENT,
    STATEMENT_CHUNK,
    STATEMENT_GET,
)
from vibesoar_layers_databricks.settings import DatabricksSettings
from vibesoar_layers_databricks.statements import ParamValue, Statement
from vibesoar_layers_databricks.transport import upload_body

Cell = str | None
MAX_CHUNKS: Final = 10_000


class LakehouseCallError(InvalidConnectorResponseError):
    """The workspace answered, but not with a usable result. ``code`` only."""

    def __init__(self, statement: str, code: str) -> None:
        self.statement = statement
        self.code = code
        super().__init__(f"layers-databricks: {statement}: {code}")


class _Answer(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)


class _Status(_Answer):
    state: Literal["PENDING", "RUNNING", "SUCCEEDED", "FAILED", "CANCELED", "CLOSED"]


class _Column(_Answer):
    name: str = Field(max_length=255)


class _Schema(_Answer):
    columns: list[_Column] = Field(max_length=64)


class _Manifest(_Answer):
    format: Literal["JSON_ARRAY"]
    schema_: _Schema = Field(alias="schema")
    total_chunk_count: int = Field(ge=0, le=MAX_CHUNKS)
    truncated: bool = False


class ChunkAnswer(_Answer):
    chunk_index: int = Field(default=0, ge=0)
    data_array: list[list[Cell]] = Field(default_factory=list)


class StatementAnswer(_Answer):
    statement_id: str = Field(pattern=r"^[A-Za-z0-9-]{1,64}$")
    status: _Status
    manifest: _Manifest | None = None
    result: ChunkAnswer | None = None


def _parse[M: BaseModel](model: type[M], body: JsonValue, statement: str) -> M:
    try:
        return model.model_validate(body)
    except ValidationError:
        raise LakehouseCallError(statement, "answer_invalid") from None


class LakehouseClient:
    """One instance's workspace, through its broker."""

    def __init__(self, broker: RequestBroker, settings: DatabricksSettings) -> None:
        self._broker = broker
        self._settings = settings

    def __repr__(self) -> str:
        return "LakehouseClient()"

    @property
    def broker(self) -> RequestBroker:
        return self._broker

    @property
    def catalog(self) -> str:
        return self._settings.catalog

    async def put_bronze(self, source: str, day: str, name: str, data: bytes, sha: str) -> None:
        """``…/landing/<source>/<day>/<name>``, overwriting the same content (a retry)."""
        params: dict[str, JsonValue] = {
            "catalog": self.catalog,
            "source": source,
            "day": day,
            "file": name,
        }
        await self._put(BRONZE_PUT, params, data, sha)

    async def put_silver(self, table: str, day: str, name: str, data: bytes, sha: str) -> None:
        """``…/landing/_silver/<table>/<day>/<name>``."""
        params: dict[str, JsonValue] = {
            "catalog": self.catalog,
            "table": table,
            "day": day,
            "file": name,
        }
        await self._put(SILVER_PUT, params, data, sha)

    async def _put(
        self, request: str, params: Mapping[str, JsonValue], data: bytes, sha: str
    ) -> None:
        """One write per session: the platform's own data path, not an action run, so the
        write budget is this one file; the idempotency key is the file's hash (CG6)."""
        session = BrokerSession(
            self._broker,
            read_mode=False,
            dry_run=False,
            testing=False,
            budget=1,
            idempotency_key=sha,
        )
        inputs = Inputs(params=params)
        rendered = self._broker.render(request, inputs, base_path=BASE_PATH)
        with upload_body(rendered.path, data):
            await session.send(request, inputs, base_path=BASE_PATH)

    async def execute(
        self, statement: Statement, values: Mapping[str, ParamValue]
    ) -> list[list[Cell]]:
        """Every row of one registered statement; an incomplete answer is an error."""
        reader = self._broker.reader()
        body: dict[str, JsonValue] = {
            "warehouse_id": self._settings.warehouse_id,
            "statement": statement.text(self.catalog),
            "parameters": [dict(p) for p in statement.parameters(values)],
            "wait_timeout": f"{self._settings.statement_wait_seconds}s",
            "on_wait_timeout": "CONTINUE",
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
        }
        raw = await reader.send(STATEMENT, Inputs(params=body), base_path=BASE_PATH)
        answer = _parse(StatementAnswer, raw, statement.name)
        answer = await self._finished(reader, answer, statement.name)
        manifest = answer.manifest
        if manifest is None:
            raise LakehouseCallError(statement.name, "no_manifest")
        if manifest.truncated:
            raise LakehouseCallError(statement.name, "truncated")
        if tuple(c.name for c in manifest.schema_.columns) != statement.columns:
            raise LakehouseCallError(statement.name, "columns_differ")
        rows: list[list[Cell]] = list(answer.result.data_array) if answer.result else []
        for index in range(1, manifest.total_chunk_count):
            chunk = await reader.send(
                STATEMENT_CHUNK,
                Inputs(params={"statement": answer.statement_id, "chunk": str(index)}),
                base_path=BASE_PATH,
            )
            parsed = _parse(ChunkAnswer, chunk, statement.name)
            if parsed.chunk_index != index:
                raise LakehouseCallError(statement.name, "chunk_out_of_order")
            rows.extend(parsed.data_array)
        width = len(statement.columns)
        if any(len(row) != width for row in rows):
            raise LakehouseCallError(statement.name, "columns_differ")
        return rows

    async def _finished(
        self, reader: BrokerSession, answer: StatementAnswer, name: str
    ) -> StatementAnswer:
        deadline = time.monotonic() + self._settings.statement_deadline_seconds
        while answer.status.state in {"PENDING", "RUNNING"}:
            if time.monotonic() > deadline:
                raise LakehouseCallError(name, "statement_timeout")
            await asyncio.sleep(self._settings.statement_poll_seconds)
            raw = await reader.send(
                STATEMENT_GET,
                Inputs(params={"statement": answer.statement_id}),
                base_path=BASE_PATH,
            )
            answer = _parse(StatementAnswer, raw, name)
        if answer.status.state != "SUCCEEDED":
            raise LakehouseCallError(name, f"statement_{answer.status.state.lower()}")
        return answer


def integer(cell: Cell, name: str) -> int:
    """A ``BIGINT`` cell (``JSON_ARRAY`` carries every value as a string)."""
    if cell is None or not cell.lstrip("-").isdigit():
        raise LakehouseCallError(name, "cell_invalid")
    return int(cell)


def cells(row: Sequence[Cell], columns: Sequence[str]) -> dict[str, Cell]:
    return dict(zip(columns, row, strict=True))
