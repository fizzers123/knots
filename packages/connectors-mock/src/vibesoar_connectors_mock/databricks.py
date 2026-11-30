"""The mock world's Databricks workspace, in process (LY-030, ADR 0019 sections 6 and 8).

One :class:`DatabricksModel` per mock world tenant. It models what KNOTS touches of a
bank's Azure Databricks workspace, and nothing else:

- **Unity Catalog**: the catalogs ``knots_prod`` and ``knots_test``, each with the volume
  ``bronze.landing`` and the tables ``bronze.events`` (the export schema, ADR 0019 section
  6.2), ``silver.signals``, ``silver.entities_daily`` and ``ops.shipments``; and the bank's
  hunting views ``sec_lake.hunting.sign_ins``, ``.proxy_hits`` and ``.peer_activity``
  (deterministic, fictional history of the demo people).
- **Two service principals** with exactly their grants: ``sp-knots-shipper`` (read and
  write the landing volumes, ``SELECT`` on ``bronze.events`` and ``silver.*``, use the
  warehouse) and ``sp-knots-hunter`` (``SELECT`` on the hunting views, use the warehouse).
  OAuth M2M: :meth:`DatabricksModel.issue_token` hands out short-lived access tokens; the
  client secret is checked by the server (``vibesoar_mockworld.lakehouse``) against the
  dev secrets, as for every product.
- **The Files API**: files in memory per volume, sizes capped (:class:`LakehouseLimits`).
- **The SQL Statement Execution API**, which is **not a SQL engine**. It answers only the
  statements of :data:`REGISTRY`, matched exactly after whitespace normalisation
  (:func:`normalise`), with typed named parameters, each implemented in Python over the
  in-memory tables. An unregistered statement is refused with a code and never echoed;
  ``EXTERNAL_LINKS`` and every format but ``JSON_ARRAY`` are refused.
- **The jobs**: ``knots-bronze-ingest`` loads the landed files into the tables on the world
  clock (every ``ingest_seconds``, idempotent by file like ``COPY INTO``), and
  ``knots-retention`` deletes rows older than the retention (then nothing is readable:
  the model has no time travel, so its physical horizon is zero).
- **The fault switch** (:meth:`DatabricksModel.set_fault`): a delay of the ingest, a file
  dropped silently, exactly one row of ``bronze.events`` altered with its hash (what only
  a reconciliation against KNOTS' seal catches), or the whole workspace unavailable.

The registered statements (``catalog`` is ``knots_prod`` or ``knots_test``):

=============================  =========================================================
``bronze.reconcile_hour``      count and root hash of a source's sealed hour, as the seal
``bronze.read_window``         replay: the export columns of a window, keyset paged
``bronze.held``                what the lakehouse holds of some ids (copies and hashes)
``bronze.count_before``        rows received before a time (``purge_effective``)
``bronze.count_all``           every row (``vs-layers decommission``)
``silver.signals_count``       rows of ``silver.signals``
``silver.entities_daily_count`` rows of ``silver.entities_daily``
``hunt.sign_ins_of_user``      ``sec_lake``: a user's sign-ins per source address
``hunt.proxy_hits_to_ip``      ``sec_lake``: proxy hits to an address per device and user
``ueba.peer_baseline``         ``sec_lake``: per metric, counts and percentiles of a group
=============================  =========================================================

:func:`statement_text` gives the exact text of each, so the adapter (LY-031) and the
connector definition (LY-032) can prove in a test that they send what the model answers.

Nothing here logs, and no error message carries a value: codes, names of registered
statements, parameters, tables and counts only.
"""

import hashlib
import hmac
import json
import math
import re
import secrets
import zlib
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, time, timedelta
from typing import Final, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from vibesoar_connectors_mock.remote.wire import (
    HUNTER,
    LAKEHOUSE_CATALOGS,
    LAKEHOUSE_HUNT_CATALOG,
    LAKEHOUSE_TOKEN_LIFETIME_SECONDS,
    LAKEHOUSE_WAREHOUSE_ID,
    MAX_INLINE_BYTES,
    SHIPPER,
    SHIPPER_PROD,
    SHIPPER_TEST,
    UUID_PATTERN,
    LakehouseFaultMode,
    ParameterType,
    StatementParameter,
    StatementRequest,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import ConnectorId, Sha256Hex, Slug
from vibesoar_contracts.layers import MAX_ITEM_BYTES, BronzeOutcome, ReasonCode, RequestName

MiB: Final = 1024 * 1024
LANDING: Final = ("bronze", "landing")
SILVER_PREFIX: Final = "_silver"
SILVER_TABLES: Final = ("signals", "entities_daily")
SILVER_KEYS: Final[Mapping[str, str]] = {"signals": "id", "entities_daily": "entity_id"}
"""The column that names a Silver row (``infra/lakehouse/databricks/tables.json``)."""
INGEST_JOB: Final = "knots-bronze-ingest"
RETENTION_JOB: Final = "knots-retention"
WAREHOUSE: Final = f"warehouse:{LAKEHOUSE_WAREHOUSE_ID}"
MAX_HELD_IDS: Final = 1000
MAX_READ_ROWS: Final = 10_000
MAX_PATH_CHARS: Final = 1024
MAX_SEGMENTS: Final = 12
HUNT_DAYS: Final = 400
ALTERED_KEY: Final = "@lakehouse.altered"
"""The key the ``alter_row`` fault adds to a payload (a count of alterations)."""
_SEGMENT: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.=-]{0,254}$")
_DAY: Final = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SOURCE: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_ENTITY: Final = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
_SILVER_ID: Final = 256
_SILVER_KEYS: Final = 64

Clock = Callable[[], datetime]
FileState = Literal["waiting", "loaded", "failed", "skipped", "dropped"]
StatementState = Literal["PENDING", "SUCCEEDED", "CANCELED"]
Privilege = Literal["READ VOLUME", "WRITE VOLUME", "SELECT", "CAN USE"]
ParamValue = str | int | bool | date | datetime
Cell = str | int | bool | float | date | datetime | list[str] | None


def _utcnow() -> datetime:
    return datetime.now(UTC)


def normalise(text: str) -> str:
    """A statement's text for matching: runs of whitespace become one space, trimmed."""
    return " ".join(text.split())


def canonical_json(value: JsonValue) -> str:
    """UTF-8 friendly canonical JSON: sorted keys, no insignificant whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def root_hash(pairs: Iterable[tuple[str, str]]) -> str:
    """KNOTS' seal root (``vibesoar_layers.bronze.root_hash``): SHA-256 over the lines
    ``<id>:<payload_sha256>\\n`` ordered by id, then hash. What ``bronze.reconcile_hour``
    computes in SQL with ``sha2(array_join(array_sort(collect_list(...)), ''), 256)``."""
    digest = hashlib.sha256()
    for item_id, sha in sorted((i.lower(), s) for i, s in pairs):
        digest.update(f"{item_id}:{sha}\n".encode("ascii"))
    return digest.hexdigest()


class LakehouseError(Exception):
    """A refusal of the workspace: an HTTP status and a Databricks error code. The
    message names codes, registered names and counts, never a value of the request."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class LakehouseLimits:
    """The model's caps (the server sets them from ``VIBESOAR_MOCK_WORLD_LAKEHOUSE_*``)."""

    max_file_bytes: int = 16 * MiB
    max_volume_bytes: int = 128 * MiB
    """All files of all volumes of one tenant together."""
    max_files: int = 10_000
    max_table_rows: int = 200_000
    max_statements: int = 128
    """Results kept per tenant; the oldest is forgotten first (then ``GET`` is 404)."""
    max_tokens: int = 64
    chunk_rows: int = 1000
    ingest_seconds: float = 300.0
    retention_days: int = 365

    @property
    def max_decompressed_bytes(self) -> int:
        return min(16 * self.max_file_bytes, 256 * MiB)


class LakehouseBronzeRow(BaseModel):
    """One row of ``<catalog>.bronze.events``: exactly the export schema's columns
    (``vibesoar_layers.export.BronzeExportRow``, ADR 0019 section 6.2), every one present.
    A landed line with a missing or an extra column fails its file, as ``COPY INTO``
    with a fixed schema does."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    id: str = Field(pattern=UUID_PATTERN)
    source_id: ConnectorId
    connector_version: int | None = Field(ge=1)
    request_name: RequestName | None
    event_kind: str = Field(min_length=1, max_length=64)
    occurred_at: AwareDatetime
    received_at: AwareDatetime
    received_date: date
    entity_ids: list[str] = Field(max_length=100)
    payload: str | None = Field(max_length=MAX_ITEM_BYTES)
    payload_sha256: Sha256Hex
    classification: Classification
    testing: bool
    outcome: BronzeOutcome
    reason: ReasonCode | None
    flow_id: Slug | None
    flow_version: int | None = Field(ge=1)
    seal_hour: AwareDatetime


BRONZE_COLUMNS: Final = tuple(LakehouseBronzeRow.model_fields)


@dataclass
class LandedFile:
    """A file of a volume. Its bytes stay in the model; only hashes and counts go out."""

    catalog: str
    path: tuple[str, ...]
    """Inside the volume: ``<source>/<day>/<name>`` or ``_silver/<table>/<day>/<name>``."""
    data: bytes = field(repr=False)
    sha256: str
    landed_at: datetime
    state: FileState = "waiting"
    code: str | None = None
    rows: int = 0
    loaded_at: datetime | None = None
    sequence: int = 0
    """The landing order (files landed in the same instant keep the order they came in)."""

    @property
    def volume_path(self) -> str:
        return "/".join(("/Volumes", self.catalog, *LANDING, *self.path))


@dataclass(frozen=True)
class Shipment:
    """A row of ``<catalog>.ops.shipments``: one per file the ingest job handled."""

    path: str
    sha256: str
    bytes: int
    rows: int
    state: FileState
    code: str | None
    handled_at: datetime


@dataclass
class _Catalog:
    events: list[LakehouseBronzeRow] = field(default_factory=list)
    silver: dict[str, list[dict[str, JsonValue]]] = field(
        default_factory=lambda: {table: [] for table in SILVER_TABLES}
    )
    shipments: list[Shipment] = field(default_factory=list)


@dataclass(frozen=True)
class SignIn:
    user_id: str
    ip_id: str
    at: datetime


@dataclass(frozen=True)
class ProxyHits:
    """Hits of one device and user to one address within one hour (a compact view row)."""

    device_id: str
    user_id: str
    ip_id: str
    first: datetime
    last: datetime
    hits: int


@dataclass(frozen=True)
class PeerActivity:
    peer_group_id: str
    user_id: str
    day: date
    metric: str
    daily_count: int


@dataclass(frozen=True)
class HuntingData:
    sign_ins: tuple[SignIn, ...]
    proxy_hits: tuple[ProxyHits, ...]
    peer_activity: tuple[PeerActivity, ...]


HUNT_PEOPLE: Final = (
    ("user:jmeier", "device:laptop-zh-0412"),
    ("user:rhuber", "device:laptop-zh-0388"),
    ("user:msteiner", "device:ctx-zh-vda-07"),
)
PEER_GROUPS: Final = (
    ("group:gg-zh-finance", ("user:jmeier", "user:msteiner", "user:rhuber")),
    ("group:gg-fs-zh01-finance-rw", ("user:jmeier", "user:rhuber")),
)
OFFICE_IPS: Final = ("ip:198.51.100.10", "ip:198.51.100.11")
PROXY_IPS: Final = ("ip:198.51.100.80", "ip:198.51.100.81")
C2_IP: Final = "ip:203.0.113.47"


def _det(*parts: object) -> int:
    """A deterministic number from ``parts`` (no randomness: digests stay stable)."""
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big")


def build_hunting(anchor: date) -> HuntingData:
    """``HUNT_DAYS`` days of fictional history up to ``anchor`` (the model's first day):
    office sign-ins on weekdays, now and then from a documentation address abroad; proxy
    hits to two documentation addresses; and, in the last two days, ``laptop-zh-0412`` of
    ``jmeier`` reaching the C2 address of SEC-INC-48213."""
    sign_ins: list[SignIn] = []
    hits: list[ProxyHits] = []
    for offset in range(HUNT_DAYS, 0, -1):
        day = anchor - timedelta(days=offset)
        start = datetime.combine(day, time(7, 0), tzinfo=UTC)
        weekday = day.weekday() < 5
        for user, device in HUNT_PEOPLE:
            if weekday:
                for n in range(2 + _det(user, day, "n") % 3):
                    remote = _det(user, day, n, "remote") % 23 == 0
                    ip = f"ip:192.0.2.{20 + _det(user, day) % 30}" if remote else None
                    ip = ip or OFFICE_IPS[_det(user, day, n) % len(OFFICE_IPS)]
                    at = start + timedelta(minutes=n * 150 + _det(user, day, n, "m") % 60)
                    sign_ins.append(SignIn(user, ip, at))
            for index, ip in enumerate(PROXY_IPS):
                count = (3 if weekday else 0) + _det(device, day, ip) % 7
                if count:
                    first = start + timedelta(hours=1 + index, minutes=_det(device, day) % 40)
                    hits.append(
                        ProxyHits(device, user, ip, first, first + timedelta(minutes=9), count)
                    )
            if user == "user:jmeier" and offset <= 2:
                first = start + timedelta(hours=6, minutes=offset * 7)
                hits.append(ProxyHits(device, user, C2_IP, first, first + timedelta(minutes=3), 4))
    per_user: dict[tuple[str, date], int] = {}
    for item in sign_ins:
        key = (item.user_id, item.at.date())
        per_user[key] = per_user.get(key, 0) + 1
    hits_per_user: dict[tuple[str, date], int] = {}
    for bucket in hits:
        key = (bucket.user_id, bucket.first.date())
        hits_per_user[key] = hits_per_user.get(key, 0) + bucket.hits
    activity: list[PeerActivity] = []
    for group, members in PEER_GROUPS:
        for offset in range(HUNT_DAYS, 0, -1):
            day = anchor - timedelta(days=offset)
            for user in members:
                activity.append(
                    PeerActivity(group, user, day, "sign_ins", per_user.get((user, day), 0))
                )
                activity.append(
                    PeerActivity(group, user, day, "proxy_hits", hits_per_user.get((user, day), 0))
                )
    return HuntingData(tuple(sign_ins), tuple(hits), tuple(activity))


@dataclass(frozen=True)
class Param:
    name: str
    type: ParameterType


@dataclass(frozen=True)
class Column:
    name: str
    type_text: str

    @property
    def type_name(self) -> str:
        return self.type_text.split("<", 1)[0]


Runner = Callable[["DatabricksModel", str, Mapping[str, ParamValue]], list[tuple[Cell, ...]]]


@dataclass(frozen=True)
class RegisteredStatement:
    """A statement the model answers: its exact text, typed parameters, result columns,
    the tables it reads (each needs ``SELECT``), and its implementation."""

    name: str
    catalog: str
    text: str
    params: tuple[Param, ...]
    columns: tuple[Column, ...]
    reads: tuple[str, ...]
    run: Runner = field(repr=False, compare=False)

    @property
    def key(self) -> str:
        return normalise(self.text)


_BRONZE_COLUMN_TYPES: Final = (
    ("id", "STRING"),
    ("source_id", "STRING"),
    ("connector_version", "BIGINT"),
    ("request_name", "STRING"),
    ("event_kind", "STRING"),
    ("occurred_at", "TIMESTAMP"),
    ("received_at", "TIMESTAMP"),
    ("received_date", "DATE"),
    ("entity_ids", "ARRAY<STRING>"),
    ("payload", "STRING"),
    ("payload_sha256", "STRING"),
    ("classification", "STRING"),
    ("testing", "BOOLEAN"),
    ("outcome", "STRING"),
    ("reason", "STRING"),
    ("flow_id", "STRING"),
    ("flow_version", "BIGINT"),
    ("seal_hour", "TIMESTAMP"),
)

RECONCILE_HOUR: Final = """
SELECT count(*) AS row_count,
       sha2(array_join(array_sort(collect_list(concat(lower(id), ':', payload_sha256, '\\n'))),
                       ''), 256) AS root_sha256
FROM {catalog}.bronze.events
WHERE source_id = :source_id AND seal_hour = :seal_hour AND testing = false
"""
READ_WINDOW: Final = """
SELECT id, source_id, connector_version, request_name, event_kind, occurred_at, received_at,
       received_date, entity_ids, payload, payload_sha256, classification, testing, outcome,
       reason, flow_id, flow_version, seal_hour
FROM {catalog}.bronze.events
WHERE source_id = :source_id
  AND received_at >= :window_start AND received_at < :window_end
  AND (testing = false OR :include_testing)
  AND (received_at > :after_received_at OR (received_at = :after_received_at AND id > :after_id))
ORDER BY received_at, id
LIMIT :row_limit
"""
HELD: Final = """
SELECT id, payload_sha256, testing, count(*) AS copies
FROM {catalog}.bronze.events
WHERE array_contains(split(:ids, ','), id)
GROUP BY id, payload_sha256, testing
ORDER BY id
"""
COUNT_BEFORE: Final = """
SELECT count(*) AS row_count FROM {catalog}.bronze.events WHERE received_at < :before
"""
COUNT_ALL: Final = "SELECT count(*) AS row_count FROM {catalog}.bronze.events"
SILVER_COUNT: Final = "SELECT count(*) AS row_count FROM {catalog}.silver.{table}"
SIGN_INS_OF_USER: Final = """
SELECT user_id, ip_id, min(signed_in_at) AS first_seen, max(signed_in_at) AS last_seen,
       count(*) AS sign_ins
FROM sec_lake.hunting.sign_ins
WHERE user_id = :user AND signed_in_at >= :since AND signed_in_at < :until
GROUP BY user_id, ip_id
ORDER BY first_seen, ip_id
"""
PROXY_HITS_TO_IP: Final = """
SELECT ip_id, device_id, user_id, min(seen_at) AS first_seen, max(seen_at) AS last_seen,
       count(*) AS hits
FROM sec_lake.hunting.proxy_hits
WHERE ip_id = :ip AND seen_at >= :since AND seen_at < :until
GROUP BY ip_id, device_id, user_id
ORDER BY first_seen, device_id
"""
PEER_BASELINE: Final = """
SELECT peer_group_id, metric, count(DISTINCT user_id) AS members, count(*) AS samples,
       percentile_disc(0.5) WITHIN GROUP (ORDER BY daily_count) AS p50,
       percentile_disc(0.9) WITHIN GROUP (ORDER BY daily_count) AS p90,
       percentile_disc(0.99) WITHIN GROUP (ORDER BY daily_count) AS p99
FROM sec_lake.hunting.peer_activity
WHERE peer_group_id = :peer_group AND day >= :since AND day < :until
GROUP BY peer_group_id, metric
ORDER BY metric
"""


def _typed[T](params: Mapping[str, ParamValue], name: str, kind: type[T]) -> T:
    """The param ``name`` as ``kind``. A ``TypeError`` is a registration bug: the runner
    and its params disagree."""
    value = params[name]
    if not isinstance(value, kind) or (kind is not bool and isinstance(value, bool)):
        raise TypeError(name)
    return value


def _str(params: Mapping[str, ParamValue], name: str) -> str:
    return _typed(params, name, str)


def _int(params: Mapping[str, ParamValue], name: str) -> int:
    return _typed(params, name, int)


def _bool(params: Mapping[str, ParamValue], name: str) -> bool:
    return _typed(params, name, bool)


def _ts(params: Mapping[str, ParamValue], name: str) -> datetime:
    return _typed(params, name, datetime)


def _day(params: Mapping[str, ParamValue], name: str) -> date:
    value = _typed(params, name, date)
    if isinstance(value, datetime):
        raise TypeError(name)
    return value


def _bronze(model: "DatabricksModel", catalog: str) -> list[LakehouseBronzeRow]:
    return model.catalog(catalog).events


def _run_reconcile(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    source, hour = _str(params, "source_id"), _ts(params, "seal_hour")
    rows = [
        r
        for r in _bronze(model, catalog)
        if r.source_id == source and r.seal_hour == hour and not r.testing
    ]
    return [(len(rows), root_hash((r.id, r.payload_sha256) for r in rows))]


def _run_read_window(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    limit = _int(params, "row_limit")
    if not 1 <= limit <= MAX_READ_ROWS:
        raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "parameter row_limit is out of range")
    source = _str(params, "source_id")
    start, end = _ts(params, "window_start"), _ts(params, "window_end")
    after, after_id = _ts(params, "after_received_at"), _str(params, "after_id")
    testing = _bool(params, "include_testing")
    rows = sorted(
        (
            r
            for r in _bronze(model, catalog)
            if r.source_id == source
            and start <= r.received_at < end
            and (not r.testing or testing)
            and (r.received_at > after or (r.received_at == after and r.id > after_id))
        ),
        key=lambda r: (r.received_at, r.id),
    )
    return [tuple(getattr(r, name) for name in BRONZE_COLUMNS) for r in rows[:limit]]


def _run_held(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    ids = set(_str(params, "ids").split(","))
    if len(ids) > MAX_HELD_IDS:
        raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "parameter ids names too many ids")
    groups: dict[tuple[str, str, bool], int] = {}
    for row in _bronze(model, catalog):
        if row.id in ids:
            key = (row.id, row.payload_sha256, row.testing)
            groups[key] = groups.get(key, 0) + 1
    return [(i, sha, testing, n) for (i, sha, testing), n in sorted(groups.items())]


def _run_count_before(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    before = _ts(params, "before")
    return [(sum(1 for r in _bronze(model, catalog) if r.received_at < before),)]


def _run_count_all(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    del params
    return [(len(_bronze(model, catalog)),)]


def _silver_count(table: str) -> Runner:
    def run(
        model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
    ) -> list[tuple[Cell, ...]]:
        del params
        return [(len(model.catalog(catalog).silver[table]),)]

    return run


def _run_sign_ins(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    del catalog
    user, since, until = _str(params, "user"), _ts(params, "since"), _ts(params, "until")
    groups: dict[tuple[str, str], list[datetime]] = {}
    for item in model.hunting().sign_ins:
        if item.user_id == user and since <= item.at < until:
            groups.setdefault((item.user_id, item.ip_id), []).append(item.at)
    found = [(u, ip, min(times), max(times), len(times)) for (u, ip), times in groups.items()]
    return [tuple(row) for row in sorted(found, key=lambda r: (r[2], r[1]))]


def _run_proxy_hits(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    del catalog
    ip, since, until = _str(params, "ip"), _ts(params, "since"), _ts(params, "until")
    groups: dict[tuple[str, str, str], tuple[datetime, datetime, int]] = {}
    for bucket in model.hunting().proxy_hits:
        if bucket.ip_id == ip and since <= bucket.first and bucket.last < until:
            key = (bucket.ip_id, bucket.device_id, bucket.user_id)
            first, last, count = groups.get(key, (bucket.first, bucket.last, 0))
            groups[key] = (min(first, bucket.first), max(last, bucket.last), count + bucket.hits)
    found = [(i, d, u, f, la, n) for (i, d, u), (f, la, n) in groups.items()]
    return [tuple(row) for row in sorted(found, key=lambda r: (r[3], r[1]))]


def _percentile(sorted_values: Sequence[int], fraction: float) -> int:
    """``percentile_disc``: the smallest value whose cumulative share reaches ``fraction``."""
    index = max(0, math.ceil(fraction * len(sorted_values)) - 1)
    return sorted_values[index]


def _run_peer_baseline(
    model: "DatabricksModel", catalog: str, params: Mapping[str, ParamValue]
) -> list[tuple[Cell, ...]]:
    del catalog
    group, since, until = _str(params, "peer_group"), _day(params, "since"), _day(params, "until")
    metrics: dict[str, tuple[set[str], list[int]]] = {}
    for item in model.hunting().peer_activity:
        if item.peer_group_id == group and since <= item.day < until:
            users, values = metrics.setdefault(item.metric, (set(), []))
            users.add(item.user_id)
            values.append(item.daily_count)
    rows: list[tuple[Cell, ...]] = []
    for metric, (users, values) in sorted(metrics.items()):
        ordered = sorted(values)
        rows.append(
            (
                group,
                metric,
                len(users),
                len(ordered),
                _percentile(ordered, 0.5),
                _percentile(ordered, 0.9),
                _percentile(ordered, 0.99),
            )
        )
    return rows


def _bronze_statements(catalog: str) -> list[RegisteredStatement]:
    events = f"{catalog}.bronze.events"
    columns = tuple(Column(name, kind) for name, kind in _BRONZE_COLUMN_TYPES)
    count = (Column("row_count", "BIGINT"),)
    found = [
        RegisteredStatement(
            "bronze.reconcile_hour",
            catalog,
            RECONCILE_HOUR.format(catalog=catalog),
            (Param("source_id", "STRING"), Param("seal_hour", "TIMESTAMP")),
            (Column("row_count", "BIGINT"), Column("root_sha256", "STRING")),
            (events,),
            _run_reconcile,
        ),
        RegisteredStatement(
            "bronze.read_window",
            catalog,
            READ_WINDOW.format(catalog=catalog),
            (
                Param("source_id", "STRING"),
                Param("window_start", "TIMESTAMP"),
                Param("window_end", "TIMESTAMP"),
                Param("include_testing", "BOOLEAN"),
                Param("after_received_at", "TIMESTAMP"),
                Param("after_id", "STRING"),
                Param("row_limit", "INT"),
            ),
            columns,
            (events,),
            _run_read_window,
        ),
        RegisteredStatement(
            "bronze.held",
            catalog,
            HELD.format(catalog=catalog),
            (Param("ids", "STRING"),),
            (
                Column("id", "STRING"),
                Column("payload_sha256", "STRING"),
                Column("testing", "BOOLEAN"),
                Column("copies", "BIGINT"),
            ),
            (events,),
            _run_held,
        ),
        RegisteredStatement(
            "bronze.count_before",
            catalog,
            COUNT_BEFORE.format(catalog=catalog),
            (Param("before", "TIMESTAMP"),),
            count,
            (events,),
            _run_count_before,
        ),
        RegisteredStatement(
            "bronze.count_all",
            catalog,
            COUNT_ALL.format(catalog=catalog),
            (),
            count,
            (events,),
            _run_count_all,
        ),
    ]
    for table in SILVER_TABLES:
        found.append(
            RegisteredStatement(
                f"silver.{table}_count",
                catalog,
                SILVER_COUNT.format(catalog=catalog, table=table),
                (),
                count,
                (f"{catalog}.silver.{table}",),
                _silver_count(table),
            )
        )
    return found


def _hunt_statements() -> list[RegisteredStatement]:
    hunt = LAKEHOUSE_HUNT_CATALOG
    window = (Param("since", "TIMESTAMP"), Param("until", "TIMESTAMP"))
    return [
        RegisteredStatement(
            "hunt.sign_ins_of_user",
            hunt,
            SIGN_INS_OF_USER,
            (Param("user", "STRING"), *window),
            (
                Column("user_id", "STRING"),
                Column("ip_id", "STRING"),
                Column("first_seen", "TIMESTAMP"),
                Column("last_seen", "TIMESTAMP"),
                Column("sign_ins", "BIGINT"),
            ),
            (f"{hunt}.hunting.sign_ins",),
            _run_sign_ins,
        ),
        RegisteredStatement(
            "hunt.proxy_hits_to_ip",
            hunt,
            PROXY_HITS_TO_IP,
            (Param("ip", "STRING"), *window),
            (
                Column("ip_id", "STRING"),
                Column("device_id", "STRING"),
                Column("user_id", "STRING"),
                Column("first_seen", "TIMESTAMP"),
                Column("last_seen", "TIMESTAMP"),
                Column("hits", "BIGINT"),
            ),
            (f"{hunt}.hunting.proxy_hits",),
            _run_proxy_hits,
        ),
        RegisteredStatement(
            "ueba.peer_baseline",
            hunt,
            PEER_BASELINE,
            (Param("peer_group", "STRING"), Param("since", "DATE"), Param("until", "DATE")),
            (
                Column("peer_group_id", "STRING"),
                Column("metric", "STRING"),
                Column("members", "BIGINT"),
                Column("samples", "BIGINT"),
                Column("p50", "BIGINT"),
                Column("p90", "BIGINT"),
                Column("p99", "BIGINT"),
            ),
            (f"{hunt}.hunting.peer_activity",),
            _run_peer_baseline,
        ),
    ]


def _registry() -> dict[str, RegisteredStatement]:
    found: dict[str, RegisteredStatement] = {}
    for statement in [
        *(s for c in LAKEHOUSE_CATALOGS for s in _bronze_statements(c)),
        *_hunt_statements(),
    ]:
        if statement.key in found:
            msg = f"statement {statement.name} is registered twice"
            raise ValueError(msg)
        found[statement.key] = statement
    return found


REGISTRY: Final[Mapping[str, RegisteredStatement]] = _registry()
"""Every statement the model answers, by its normalised text."""
STATEMENT_NAMES: Final = tuple(sorted({s.name for s in REGISTRY.values()}))


def registered(name: str, catalog: str | None = None) -> RegisteredStatement:
    """The registered statement ``name`` (of ``catalog`` for the ``bronze.*`` and
    ``silver.*`` ones; the hunting ones have one catalog, ``sec_lake``)."""
    for statement in REGISTRY.values():
        if statement.name == name and (catalog is None or statement.catalog == catalog):
            return statement
    msg = f"no registered statement {name!r}"
    raise KeyError(msg)


def statement_text(name: str, catalog: str | None = None) -> str:
    """The exact text the model answers for ``name``, normalised (what to send)."""
    return registered(name, catalog).key


def _shipper_grants(
    catalogs: Sequence[str] = LAKEHOUSE_CATALOGS,
) -> frozenset[tuple[Privilege, str]]:
    found: set[tuple[Privilege, str]] = {("CAN USE", WAREHOUSE)}
    for catalog in catalogs:
        volume = ".".join((catalog, *LANDING))
        found |= {("READ VOLUME", volume), ("WRITE VOLUME", volume)}
        found.add(("SELECT", f"{catalog}.bronze.events"))
        found |= {("SELECT", f"{catalog}.silver.{table}") for table in SILVER_TABLES}
    return frozenset(found)


GRANTS: Final[Mapping[str, frozenset[tuple[Privilege, str]]]] = {
    SHIPPER.client_id: _shipper_grants(),
    SHIPPER_PROD.client_id: _shipper_grants(("knots_prod",)),
    SHIPPER_TEST.client_id: _shipper_grants(("knots_test",)),
    HUNTER.client_id: frozenset(
        {
            ("CAN USE", WAREHOUSE),
            *(
                ("SELECT", f"{LAKEHOUSE_HUNT_CATALOG}.hunting.{view}")
                for view in ("sign_ins", "proxy_hits", "peer_activity")
            ),
        }
    ),
}
"""Each principal's privileges, exactly (ADR 0019 section 6.1): KNOTS' shipper cannot
alter or delete what it shipped, and the hunter reads the hunting views only. LY-033's
per-environment shippers hold nothing in the other environment's catalog."""


def _require(principal: str, privilege: Privilege, securable: str) -> None:
    if (privilege, securable) not in GRANTS.get(principal, frozenset()):
        msg = f"the principal lacks {privilege} on {securable}"
        raise LakehouseError(403, "PERMISSION_DENIED", msg)


def _parse(param: Param, given: StatementParameter) -> ParamValue:
    if given.type.strip().upper() != param.type:
        msg = f"parameter {param.name} must have type {param.type}"
        raise LakehouseError(400, "INVALID_PARAMETER_VALUE", msg)
    raw = given.value
    invalid = LakehouseError(
        400, "INVALID_PARAMETER_VALUE", f"parameter {param.name} is not a valid {param.type}"
    )
    if raw is None:
        raise invalid
    try:
        if param.type == "STRING":
            return raw
        if param.type in {"BIGINT", "INT"}:
            if not re.fullmatch(r"-?\d{1,19}", raw):
                raise invalid
            value = int(raw)
            bound = 2**63 if param.type == "BIGINT" else 2**31
            if not -bound <= value < bound:
                raise invalid
            return value
        if param.type == "BOOLEAN":
            if raw.lower() not in {"true", "false"}:
                raise invalid
            return raw.lower() == "true"
        if param.type == "DATE":
            if not _DAY.fullmatch(raw):
                raise invalid
            return date.fromisoformat(raw)
        moment = datetime.fromisoformat(raw)
        return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
    except ValueError:
        raise invalid from None


def cell_text(value: Cell) -> str | None:
    """A cell as ``JSON_ARRAY`` carries it: every value a string (or ``null``)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, list):
        return json.dumps(value, separators=(",", ":"))
    return str(value)


@dataclass
class StoredStatement:
    """A statement's result, kept for ``GET`` and the chunks (its principal's only)."""

    statement_id: str
    principal: str
    name: str
    state: StatementState
    columns: tuple[Column, ...]
    rows: list[list[str | None]] = field(repr=False)
    truncated: bool
    chunk_rows: int

    @property
    def chunk_count(self) -> int:
        return max(1, math.ceil(len(self.rows) / self.chunk_rows))

    def chunk(self, index: int) -> list[list[str | None]]:
        if not 0 <= index < self.chunk_count:
            raise LakehouseError(404, "RESOURCE_DOES_NOT_EXIST", "no such result chunk")
        return self.rows[index * self.chunk_rows : (index + 1) * self.chunk_rows]


@dataclass(frozen=True)
class AlteredRow:
    """The row the ``alter_row`` fault altered: its id, source, seal hour and hashes."""

    catalog: str
    row_id: str
    source_id: str
    seal_hour: datetime
    sha256_before: str
    sha256_after: str


@dataclass(frozen=True)
class HeldRow:
    """What the lakehouse holds of one id (``ConformanceHarness.held``)."""

    payload_sha256: str
    testing: bool
    copies: int


@dataclass(frozen=True)
class FaultOutcome:
    mode: LakehouseFaultMode
    catalog: str
    pending: bool = False
    altered: AlteredRow | None = None


@dataclass
class LakehouseFaults:
    delay_seconds: float = 0.0
    drop_files: int = 0
    alter: tuple[str, str | None, str | None] | None = None
    """``(catalog, row id, source id)`` of an ``alter_row`` waiting for a row."""
    unavailable: bool = False


@dataclass(frozen=True)
class JobReport:
    job: str
    run_id: int
    ran_at: datetime
    files_loaded: int = 0
    files_failed: int = 0
    files_skipped: int = 0
    files_dropped: int = 0
    files_waiting: int = 0
    rows_loaded: int = 0
    rows_deleted: int = 0
    rows_altered: int = 0


@dataclass(frozen=True)
class DirectoryEntry:
    path: str
    name: str
    is_directory: bool
    file_size: int | None
    last_modified: datetime | None


@dataclass(frozen=True)
class DigestObject:
    """One object for the CN-022 digest: where it is, its state (hashed by the digest,
    never sent), and the entity ids it belongs to."""

    collection: str
    key: str
    member: str | None
    state: JsonValue = field(repr=False)
    entity_ids: tuple[str, ...] = ()


def parse_volume_path(path: str) -> tuple[str, tuple[str, str], tuple[str, ...]]:
    """``/Volumes/<catalog>/<schema>/<volume>/<path...>`` as (catalog, (schema, volume),
    path inside the volume). Refuses traversal, odd characters and unknown volumes."""
    if len(path) > MAX_PATH_CHARS or not path.startswith("/Volumes/"):
        raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "the path is not a volume path")
    parts = path.removeprefix("/Volumes/").rstrip("/").split("/")
    if len(parts) > MAX_SEGMENTS or not all(_SEGMENT.fullmatch(p) for p in parts):
        raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "the path is not a volume path")
    if len(parts) < 3:
        raise LakehouseError(404, "NOT_FOUND", "no such volume")
    catalog, schema, volume = parts[:3]
    if catalog not in LAKEHOUSE_CATALOGS or (schema, volume) != LANDING:
        raise LakehouseError(404, "NOT_FOUND", "no such volume")
    return catalog, (schema, volume), tuple(parts[3:])


def _decompress(data: bytes, limit: int) -> bytes | None:
    """The gzip content of ``data``, or ``None`` if it is not gzip or larger than ``limit``."""
    try:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = inflater.decompress(data, limit + 1)
    except zlib.error:
        return None
    if len(out) > limit or not inflater.eof or inflater.unconsumed_tail:
        return None
    return out


def _lines(content: bytes) -> list[bytes]:
    return [line for line in content.split(b"\n") if line.strip()]


class DatabricksModel:
    """One tenant's workspace. Synchronous and single-threaded, like the mock world's
    event loop; the server serialises access by construction."""

    def __init__(
        self,
        *,
        limits: LakehouseLimits | None = None,
        clock: Clock = _utcnow,
    ) -> None:
        self.limits = limits if limits is not None else LakehouseLimits()
        self.clock = clock
        self.faults = LakehouseFaults()
        self._catalogs = {catalog: _Catalog() for catalog in LAKEHOUSE_CATALOGS}
        self._files: dict[tuple[str, tuple[str, ...]], LandedFile] = {}
        self._tokens: dict[str, tuple[str, datetime]] = {}
        self._statements: OrderedDict[str, StoredStatement] = OrderedDict()
        self._registry: dict[str, RegisteredStatement] = dict(REGISTRY)
        self._hunting: HuntingData | None = None
        started = clock()
        self._anchor = started.astimezone(UTC).date()
        self._next_ingest = started + timedelta(seconds=self.limits.ingest_seconds)
        self._next_retention = started + timedelta(days=1)
        self._runs = 0
        self._landed = 0

    def configure(self, limits: LakehouseLimits) -> None:
        self.limits = limits
        self._next_ingest = min(
            self._next_ingest, self.clock() + timedelta(seconds=limits.ingest_seconds)
        )

    def register(self, statement: RegisteredStatement) -> None:
        """Register one more statement on this model (tests only; the HTTP API cannot)."""
        if statement.key in self._registry:
            msg = f"statement {statement.name} is registered already"
            raise ValueError(msg)
        self._registry[statement.key] = statement

    def catalog(self, catalog: str) -> _Catalog:
        try:
            return self._catalogs[catalog]
        except KeyError:
            raise LakehouseError(404, "NOT_FOUND", "no such catalog") from None

    def hunting(self) -> HuntingData:
        if self._hunting is None:
            self._hunting = build_hunting(self._anchor)
        return self._hunting

    @property
    def next_ingest_at(self) -> datetime:
        return self._next_ingest

    def issue_token(self, client_id: str) -> str:
        """A fresh access token for ``client_id`` (the server checked its secret)."""
        now = self.clock()
        self._tokens = {t: v for t, v in self._tokens.items() if v[1] > now}
        while len(self._tokens) >= self.limits.max_tokens:
            del self._tokens[min(self._tokens, key=lambda t: self._tokens[t][1])]
        token = secrets.token_urlsafe(32)
        expires = now + timedelta(seconds=LAKEHOUSE_TOKEN_LIFETIME_SECONDS)
        self._tokens[token] = (client_id, expires)
        return token

    def principal_of(self, presented: str) -> str | None:
        """The principal of a live access token of this tenant, compared in constant time."""
        now = self.clock()
        found: str | None = None
        for token, (principal, expires) in self._tokens.items():
            if hmac.compare_digest(presented.encode(), token.encode()) and expires > now:
                found = principal
        return found

    def has_token(self, presented: str) -> bool:
        """Whether ``presented`` is any token this tenant issued (live or not)."""
        return any(hmac.compare_digest(presented.encode(), t.encode()) for t in self._tokens)

    def put_file(self, principal: str, volume_path: str, data: bytes, *, overwrite: bool) -> None:
        """Land a file on a volume. COPY INTO keeps its load history by path, so a file that
        was already loaded keeps its state and is not loaded again."""
        catalog, volume, path = parse_volume_path(volume_path)
        _require(principal, "WRITE VOLUME", ".".join((catalog, *volume)))
        if not path:
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "the path names no file")
        if len(data) > self.limits.max_file_bytes:
            raise LakehouseError(400, "RESOURCE_EXHAUSTED", "the file is larger than allowed")
        key = (catalog, path)
        existing = self._files.get(key)
        if any(k[0] == catalog and k[1][: len(path)] == path for k in self._files if k != key):
            raise LakehouseError(409, "ALREADY_EXISTS", "a directory exists at this path")
        if any(k[0] == catalog and path[: len(k[1])] == k[1] for k in self._files if k != key):
            raise LakehouseError(409, "ALREADY_EXISTS", "a file exists on this path")
        if existing is not None and not overwrite:
            raise LakehouseError(409, "ALREADY_EXISTS", "the file exists")
        used = sum(len(f.data) for f in self._files.values()) - (
            len(existing.data) if existing else 0
        )
        if used + len(data) > self.limits.max_volume_bytes or (
            existing is None and len(self._files) >= self.limits.max_files
        ):
            raise LakehouseError(400, "RESOURCE_EXHAUSTED", "the volume is full")
        sha = hashlib.sha256(data).hexdigest()
        if existing is not None and existing.state == "loaded":
            existing.data, existing.sha256 = data, sha
            return
        self._landed += 1
        self._files[key] = LandedFile(catalog, path, data, sha, self.clock(), sequence=self._landed)

    def get_file(self, principal: str, volume_path: str) -> LandedFile:
        catalog, volume, path = parse_volume_path(volume_path)
        _require(principal, "READ VOLUME", ".".join((catalog, *volume)))
        found = self._files.get((catalog, path))
        if found is None:
            raise LakehouseError(404, "NOT_FOUND", "no such file")
        return found

    def list_directory(self, principal: str, volume_path: str) -> list[DirectoryEntry]:
        catalog, volume, path = parse_volume_path(volume_path)
        _require(principal, "READ VOLUME", ".".join((catalog, *volume)))
        if (catalog, path) in self._files:
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "the path is a file")
        base = "/".join(("/Volumes", catalog, *volume, *path))
        files: dict[str, LandedFile] = {}
        directories: set[str] = set()
        for (owner, file_path), item in self._files.items():
            if owner != catalog or file_path[: len(path)] != path or len(file_path) == len(path):
                continue
            child = file_path[len(path)]
            if len(file_path) == len(path) + 1:
                files[child] = item
            else:
                directories.add(child)
        if path and not files and not directories:
            raise LakehouseError(404, "NOT_FOUND", "no such directory")
        entries = [DirectoryEntry(f"{base}/{d}", d, True, None, None) for d in directories]
        entries += [
            DirectoryEntry(f"{base}/{n}", n, False, len(f.data), f.landed_at)
            for n, f in files.items()
        ]
        return sorted(entries, key=lambda e: e.name)

    def files(self, catalog: str | None = None) -> list[LandedFile]:
        """The landed files (the backend's side), oldest first."""
        return [f for f in self._files.values() if catalog is None or f.catalog == catalog]

    def execute(self, principal: str, request: StatementRequest) -> StoredStatement:
        """Run one registered statement as ``principal``. Every refusal is a
        :class:`LakehouseError` that never echoes the statement or a value."""
        self.tick()
        if request.warehouse_id != LAKEHOUSE_WAREHOUSE_ID:
            raise LakehouseError(404, "RESOURCE_DOES_NOT_EXIST", "no such warehouse")
        _require(principal, "CAN USE", WAREHOUSE)
        if request.disposition == "EXTERNAL_LINKS":
            msg = "disposition EXTERNAL_LINKS is not offered: INLINE only (same origin)"
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", msg)
        if request.disposition != "INLINE":
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "disposition must be INLINE")
        if request.format != "JSON_ARRAY":
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "format must be JSON_ARRAY")
        statement = self._registry.get(normalise(request.statement))
        if statement is None:
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "the statement is not registered")
        params = self._params(statement, request.parameters)
        for table in statement.reads:
            _require(principal, "SELECT", table)
        rows = statement.run(self, statement.catalog, params)
        texts, truncated = self._bounded(rows, request.row_limit, request.byte_limit)
        stored = StoredStatement(
            statement_id=_statement_id(),
            principal=principal,
            name=statement.name,
            state="PENDING" if request.wait_timeout == "0s" else "SUCCEEDED",
            columns=statement.columns,
            rows=texts,
            truncated=truncated,
            chunk_rows=self.limits.chunk_rows,
        )
        self._statements[stored.statement_id] = stored
        while len(self._statements) > self.limits.max_statements:
            self._statements.popitem(last=False)
        return stored

    @staticmethod
    def _params(
        statement: RegisteredStatement, given: Sequence[StatementParameter]
    ) -> dict[str, ParamValue]:
        names = [p.name for p in given]
        if len(set(names)) != len(names):
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", "a parameter is given twice")
        declared = {p.name: p for p in statement.params}
        if any(name not in declared for name in names):
            msg = f"{statement.name} takes no such parameter"
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", msg)
        by_name = {p.name: p for p in given}
        missing = [name for name in declared if name not in by_name]
        if missing:
            msg = f"parameter {missing[0]} is missing"
            raise LakehouseError(400, "INVALID_PARAMETER_VALUE", msg)
        return {name: _parse(param, by_name[name]) for name, param in declared.items()}

    @staticmethod
    def _bounded(
        rows: list[tuple[Cell, ...]], row_limit: int | None, byte_limit: int | None
    ) -> tuple[list[list[str | None]], bool]:
        limit_bytes = min(byte_limit or MAX_INLINE_BYTES, MAX_INLINE_BYTES)
        out: list[list[str | None]] = []
        size = 0
        for row in rows:
            texts = [cell_text(value) for value in row]
            size += len(json.dumps(texts, separators=(",", ":")).encode("utf-8"))
            if (row_limit is not None and len(out) >= row_limit) or size > limit_bytes:
                return out, True
            out.append(texts)
        return out, False

    def statement(self, principal: str, statement_id: str) -> StoredStatement:
        """A stored result of ``principal`` (another principal's is 404). A ``PENDING``
        one (``wait_timeout: 0s``) has finished by the first ``GET``."""
        found = self._statements.get(statement_id)
        if found is None or found.principal != principal:
            raise LakehouseError(404, "RESOURCE_DOES_NOT_EXIST", "no such statement")
        if found.state == "PENDING":
            found.state = "SUCCEEDED"
        return found

    def cancel(self, principal: str, statement_id: str) -> None:
        found = self.statement(principal, statement_id)
        found.state = "CANCELED"
        found.rows = []

    def tick(self) -> None:
        """Run the jobs that are due on the world clock (the schedules of ADR 0019 6.1)."""
        now = self.clock()
        if now >= self._next_ingest:
            self.run_ingest()
            self._next_ingest = now + timedelta(seconds=self.limits.ingest_seconds)
        if now >= self._next_retention:
            self.run_retention()
            self._next_retention = now + timedelta(days=1)

    def _run_id(self) -> int:
        self._runs += 1
        return self._runs

    def run_ingest(self) -> JobReport:
        """``knots-bronze-ingest``: every waiting file that is due, oldest first, into its
        table; idempotent by file. A file with one invalid line fails as a whole. A dropped
        file is lost silently: no shipment row, no table row."""
        now = self.clock()
        loaded = failed = skipped = dropped = waiting = rows = 0
        due = sorted(
            (f for f in self._files.values() if f.state == "waiting"),
            key=lambda f: (f.landed_at, f.sequence),
        )
        for item in due:
            if now < item.landed_at + timedelta(seconds=self.faults.delay_seconds):
                waiting += 1
                continue
            if self.faults.drop_files > 0:
                self.faults.drop_files -= 1
                item.state = "dropped"
                dropped += 1
                continue
            state, code, count = self._load(item)
            item.state, item.code, item.rows, item.loaded_at = state, code, count, now
            shipment = Shipment(
                item.volume_path, item.sha256, len(item.data), count, state, code, now
            )
            self.catalog(item.catalog).shipments.append(shipment)
            loaded += state == "loaded"
            failed += state == "failed"
            skipped += state == "skipped"
            rows += count
        altered = 0
        if self.faults.alter is not None and rows:
            catalog, row_id, source_id = self.faults.alter
            if self.alter_one_row(catalog, row_id=row_id, source_id=source_id) is not None:
                self.faults.alter = None
                altered = 1
        return JobReport(
            INGEST_JOB,
            self._run_id(),
            now,
            files_loaded=loaded,
            files_failed=failed,
            files_skipped=skipped,
            files_dropped=dropped,
            files_waiting=waiting,
            rows_loaded=rows,
            rows_altered=altered,
        )

    def _load(self, item: LandedFile) -> tuple[FileState, str | None, int]:
        path = item.path
        silver = len(path) == 4 and path[0] == SILVER_PREFIX and path[1] in SILVER_TABLES
        bronze = len(path) == 3 and _SOURCE.fullmatch(path[0]) is not None
        if (
            not (silver or bronze)
            or not _DAY.fullmatch(path[-2])
            or not path[-1].endswith(".ndjson.gz")
        ):
            return "skipped", "unexpected_path", 0
        content = _decompress(item.data, self.limits.max_decompressed_bytes)
        if content is None:
            return "failed", "not_gzip", 0
        lines = _lines(content)
        target = self.catalog(item.catalog)
        if silver:
            table = path[1]
            key = SILVER_KEYS[table]
            records = [_silver_row(line, key) for line in lines]
            if any(r is None for r in records):
                return "failed", "schema_mismatch", 0
            if len(target.silver[table]) + len(records) > self.limits.max_table_rows:
                return "failed", "table_full", 0
            target.silver[table].extend(r for r in records if r is not None)
            return "loaded", None, len(records)
        try:
            parsed = [LakehouseBronzeRow.model_validate_json(line) for line in lines]
        except ValidationError:
            return "failed", "schema_mismatch", 0
        if len(target.events) + len(parsed) > self.limits.max_table_rows:
            return "failed", "table_full", 0
        target.events.extend(_utc_row(row) for row in parsed)
        return "loaded", None, len(parsed)

    def run_retention(self, before: datetime | None = None) -> JobReport:
        """``knots-retention``: ``DELETE`` older than the retention, then ``VACUUM``. The
        model keeps no time travel, so a deleted row is unreadable at once."""
        now = self.clock()
        horizon = before if before is not None else now - timedelta(days=self.limits.retention_days)
        deleted = 0
        for data in self._catalogs.values():
            kept = [row for row in data.events if row.received_at >= horizon]
            deleted += len(data.events) - len(kept)
            data.events = kept
        return JobReport(RETENTION_JOB, self._run_id(), now, rows_deleted=deleted)

    def set_fault(
        self,
        mode: LakehouseFaultMode,
        *,
        catalog: str = LAKEHOUSE_CATALOGS[0],
        seconds: float = 600.0,
        times: int = 1,
        row_id: str | None = None,
        source_id: str | None = None,
    ) -> FaultOutcome:
        """Set one fault (``none`` clears every fault). See ``LakehouseFaultMode``."""
        self.catalog(catalog)
        if mode == "none":
            self.faults = LakehouseFaults()
            return FaultOutcome(mode, catalog)
        if mode == "delay":
            self.faults.delay_seconds = seconds
        elif mode == "drop_file":
            self.faults.drop_files = times
        elif mode == "unavailable":
            self.faults.unavailable = True
        else:
            altered = self.alter_one_row(catalog, row_id=row_id, source_id=source_id)
            if altered is None:
                self.faults.alter = (catalog, row_id, source_id)
                return FaultOutcome(mode, catalog, pending=True)
            return FaultOutcome(mode, catalog, altered=altered)
        return FaultOutcome(mode, catalog)

    def alter_one_row(
        self, catalog: str, *, row_id: str | None = None, source_id: str | None = None
    ) -> AlteredRow | None:
        """Alter **exactly one** sealed row of ``<catalog>.bronze.events``: its payload
        gains (or counts up) the key ``ALTERED_KEY`` and its ``payload_sha256`` is
        recomputed, as an attacker on the lakehouse side would. A re-hash of the row
        passes; only the reconciliation of its sealed hour against KNOTS' seal (count and
        root hash) catches it. ``ALTERED_KEY`` is a counter, so a row altered twice changes
        twice.

        The row is ``row_id``, or the first non-testing row by (seal hour, source, id),
        optionally of ``source_id``. ``None`` when the table holds no such row."""
        events = self.catalog(catalog).events
        candidates = [
            (row.seal_hour, row.source_id, row.id, index)
            for index, row in enumerate(events)
            if not row.testing
            and (row_id is None or row.id == row_id)
            and (source_id is None or row.source_id == source_id)
        ]
        if not candidates:
            return None
        index = min(candidates)[3]
        row = events[index]
        if row.payload is not None:
            loaded = json.loads(row.payload)
            body: dict[str, JsonValue] = loaded if isinstance(loaded, dict) else {"value": loaded}
            previous = body.get(ALTERED_KEY)
            body[ALTERED_KEY] = previous + 1 if isinstance(previous, int) else 1
            payload: str | None = canonical_json(body)
            sha = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        else:
            payload = None
            sha = hashlib.sha256(f"altered:{row.payload_sha256}".encode("ascii")).hexdigest()
        events[index] = row.model_copy(update={"payload": payload, "payload_sha256": sha})
        return AlteredRow(catalog, row.id, row.source_id, row.seal_hour, row.payload_sha256, sha)

    def events(self, catalog: str) -> tuple[LakehouseBronzeRow, ...]:
        return tuple(self.catalog(catalog).events)

    def silver(self, catalog: str, table: str) -> tuple[dict[str, JsonValue], ...]:
        return tuple(self.catalog(catalog).silver[table])

    def shipments(self, catalog: str) -> tuple[Shipment, ...]:
        return tuple(self.catalog(catalog).shipments)

    def held(self, catalog: str, ids: Iterable[str]) -> dict[str, HeldRow]:
        """What ``<catalog>.bronze.events`` holds of ``ids``: copies and the first hash."""
        wanted = set(ids)
        found: dict[str, HeldRow] = {}
        for row in self.catalog(catalog).events:
            if row.id not in wanted:
                continue
            seen = found.get(row.id)
            found[row.id] = (
                HeldRow(row.payload_sha256, row.testing, 1)
                if seen is None
                else replace(seen, copies=seen.copies + 1)
            )
        return found

    def digest_objects(self) -> list[DigestObject]:
        """Every object of the workspace KNOTS or a job changes: files, rows of
        ``bronze.events`` (one per copy) and of the Silver tables. Not the hunting views
        (fixed), not tokens or statement results (a read must not change the digest)."""
        objects: list[DigestObject] = []
        for item in self._files.values():
            state: JsonValue = {
                "sha256": item.sha256,
                "bytes": len(item.data),
                "state": item.state,
                "rows": item.rows,
            }
            key = ":".join((item.catalog, *item.path))
            objects.append(DigestObject("files", key, None, state))
        for catalog, data in self._catalogs.items():
            copies: dict[str, int] = {}
            for row in data.events:
                copy = copies.get(row.id, 0)
                copies[row.id] = copy + 1
                entities = tuple(e.lower() for e in row.entity_ids if _ENTITY.fullmatch(e.lower()))
                objects.append(
                    DigestObject(
                        "bronze_events",
                        f"{catalog}:{row.id}",
                        str(copy),
                        row.model_dump(mode="json"),
                        entities,
                    )
                )
            for table, records in data.silver.items():
                seen: dict[str, int] = {}
                for record in records:
                    record_id = str(record.get(SILVER_KEYS[table]))
                    copy = seen.get(record_id, 0)
                    seen[record_id] = copy + 1
                    objects.append(
                        DigestObject(
                            f"silver_{table}",
                            f"{catalog}:{record_id}",
                            str(copy),
                            record,
                            _record_entities(record),
                        )
                    )
        return objects


def _statement_id() -> str:
    raw = secrets.token_hex(16)
    return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"


def _utc_row(row: LakehouseBronzeRow) -> LakehouseBronzeRow:
    return row.model_copy(
        update={
            "occurred_at": row.occurred_at.astimezone(UTC),
            "received_at": row.received_at.astimezone(UTC),
            "seal_hour": row.seal_hour.astimezone(UTC),
        }
    )


def _silver_row(line: bytes, key: str = "id") -> dict[str, JsonValue] | None:
    """A Silver line: a JSON object with its key column (``id``, or ``entity_id`` for
    ``entities_daily``), at most 64 columns, and never ``ticket_id`` (Gold stays home,
    LG1)."""
    try:
        loaded = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(loaded, dict) or len(loaded) > _SILVER_KEYS or "ticket_id" in loaded:
        return None
    record_id = loaded.get(key)
    if not isinstance(record_id, str) or not 1 <= len(record_id) <= _SILVER_ID:
        return None
    record: dict[str, JsonValue] = loaded
    return record


def _record_entities(record: Mapping[str, JsonValue]) -> tuple[str, ...]:
    found: list[str] = []
    for key in ("entity_id", "entity_ids"):
        value = record.get(key)
        values = value if isinstance(value, list) else [value]
        found += [v.lower() for v in values if isinstance(v, str) and _ENTITY.fullmatch(v.lower())]
    return tuple(found)


__all__ = [
    "BRONZE_COLUMNS",
    "GRANTS",
    "HUNT_PEOPLE",
    "INGEST_JOB",
    "PEER_GROUPS",
    "REGISTRY",
    "RETENTION_JOB",
    "STATEMENT_NAMES",
    "AlteredRow",
    "Column",
    "DatabricksModel",
    "DigestObject",
    "DirectoryEntry",
    "FaultOutcome",
    "HeldRow",
    "HuntingData",
    "JobReport",
    "LakehouseBronzeRow",
    "LakehouseError",
    "LakehouseFaults",
    "LakehouseLimits",
    "LandedFile",
    "Param",
    "RegisteredStatement",
    "Shipment",
    "StoredStatement",
    "build_hunting",
    "canonical_json",
    "cell_text",
    "normalise",
    "parse_volume_path",
    "registered",
    "root_hash",
    "statement_text",
]
