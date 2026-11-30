"""The adapter's named statements: code, never content (LY-031).

Shipping is the platform's own data path, so what KNOTS may ask the workspace is fixed
here: one parameterised ``SELECT`` per need, over ``<catalog>.bronze.events`` only, with
typed named parameters (``:source_id``). Nothing is ever interpolated into a text but the
catalog, which is configuration (``knots_prod`` or ``knots_test``) and checked against
that closed set. The shipper holds no ``MODIFY`` (LY-033), so none of them could change
anything even if it tried.

The mock world's model answers exactly these texts after whitespace normalisation
(``vibesoar_connectors_mock.databricks``, LY-030); a test proves they are byte-equal.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from typing import Final, Literal

ParameterType = Literal["STRING", "BIGINT", "INT", "BOOLEAN", "DATE", "TIMESTAMP"]
ParamValue = str | int | bool | date | datetime
CATALOGS: Final = frozenset({"knots_prod", "knots_test"})


@dataclass(frozen=True, slots=True)
class Statement:
    """One registered statement: its text, its typed parameters and its result columns."""

    name: str
    template: str
    params: tuple[tuple[str, ParameterType], ...]
    columns: tuple[str, ...]

    def text(self, catalog: str) -> str:
        if catalog not in CATALOGS:
            msg = "unknown catalog"
            raise ValueError(msg)
        return " ".join(self.template.format(catalog=catalog).split())

    def parameters(self, values: Mapping[str, ParamValue]) -> list[dict[str, str]]:
        """The ``parameters`` of the request, every one declared and typed; anything else
        is refused before a request is built."""
        if set(values) != {name for name, _kind in self.params}:
            msg = f"{self.name}: the parameters are not the statement's"
            raise ValueError(msg)
        return [
            {"name": name, "type": kind, "value": _text(values[name], kind)}
            for name, kind in self.params
        ]


def _text(value: ParamValue, kind: ParameterType) -> str:
    if kind == "BOOLEAN":
        if not isinstance(value, bool):
            raise TypeError(kind)
        return "true" if value else "false"
    if kind in {"INT", "BIGINT"}:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(kind)
        return str(value)
    if kind == "TIMESTAMP":
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise TypeError(kind)
        return value.isoformat()
    if kind == "DATE":
        if isinstance(value, datetime) or not isinstance(value, date):
            raise TypeError(kind)
        return value.isoformat()
    if not isinstance(value, str):
        raise TypeError(kind)
    return value


BRONZE_COLUMNS: Final = (
    "id",
    "source_id",
    "connector_version",
    "request_name",
    "event_kind",
    "occurred_at",
    "received_at",
    "received_date",
    "entity_ids",
    "payload",
    "payload_sha256",
    "classification",
    "testing",
    "outcome",
    "reason",
    "flow_id",
    "flow_version",
    "seal_hour",
)
"""``bronze.events``: the export schema (``vibesoar_layers.export.EXPORT_FIELDS``)."""

RECONCILE_HOUR: Final = Statement(
    "bronze.reconcile_hour",
    """
SELECT count(*) AS row_count,
       sha2(array_join(array_sort(collect_list(concat(lower(id), ':', payload_sha256, '\\n'))),
                       ''), 256) AS root_sha256
FROM {catalog}.bronze.events
WHERE source_id = :source_id AND seal_hour = :seal_hour AND testing = false
""",
    (("source_id", "STRING"), ("seal_hour", "TIMESTAMP")),
    ("row_count", "root_sha256"),
)
"""The count and root hash of one source's sealed hour, as ``bronze_seals`` holds them."""

READ_WINDOW: Final = Statement(
    "bronze.read_window",
    """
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
""",
    (
        ("source_id", "STRING"),
        ("window_start", "TIMESTAMP"),
        ("window_end", "TIMESTAMP"),
        ("include_testing", "BOOLEAN"),
        ("after_received_at", "TIMESTAMP"),
        ("after_id", "STRING"),
        ("row_limit", "INT"),
    ),
    BRONZE_COLUMNS,
)
"""Replay beyond local retention: the export columns of a window, keyset paged."""

HELD: Final = Statement(
    "bronze.held",
    """
SELECT id, payload_sha256, testing, count(*) AS copies
FROM {catalog}.bronze.events
WHERE array_contains(split(:ids, ','), id)
GROUP BY id, payload_sha256, testing
ORDER BY id
""",
    (("ids", "STRING"),),
    ("id", "payload_sha256", "testing", "copies"),
)
"""What the lakehouse holds of some ids (the conformance harness's view of the backend)."""

COUNT_BEFORE: Final = Statement(
    "bronze.count_before",
    """
SELECT count(*) AS row_count FROM {catalog}.bronze.events WHERE received_at < :before
""",
    (("before", "TIMESTAMP"),),
    ("row_count",),
)
"""The ``purge`` probe: rows received before a time (``purge_effective``)."""

COUNT_ALL: Final = Statement(
    "bronze.count_all",
    "SELECT count(*) AS row_count FROM {catalog}.bronze.events",
    (),
    ("row_count",),
)
"""``vs-layers decommission``: every row the backend still holds (0 is the evidence)."""

STATEMENTS: Final = (RECONCILE_HOUR, READ_WINDOW, HELD, COUNT_BEFORE, COUNT_ALL)
MAX_HELD_IDS: Final = 1000
