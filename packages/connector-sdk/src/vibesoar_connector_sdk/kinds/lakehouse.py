"""Lakehouse query kinds (LY-032, ADR 0019 section 8, LAYERS L15): ``lakehouse.hunt`` and
``ueba.peer_baseline``.

Both are implemented by named statements of a connector definition (``RequestSpec
.statements``), never by free SQL: the params are typed here, the statement text is
content behind four-eyes and owner approval (ADR 0018 K5).

- ``lakehouse.hunt``: a template id (the statement's name), one entity id and a window
  (``vibesoar_contracts.lakehouse_hunts.LakehouseHuntParams``). Its rows are **entity ids,
  times and counts only** (:class:`HuntRecord`): every column is an entity-id column
  (``*_id``), a time column (``at``, ``first_seen``, ``last_seen``) or the one count
  column. Anything else fails the row (CG8, LY-T9), so a template cannot carry text,
  payloads or personal attributes back into KNOTS, even when its statement selects them.
- ``ueba.peer_baseline``: one peer group and a window of days; per metric, the members,
  the samples and the 50th, 90th and 99th percentiles of the daily counts
  (:class:`PeerBaseline`). UEBA reads it for its peers' baselines when the step provider
  names it (``vibesoar_worker.ueba.collect``).
"""

import re
from collections.abc import Mapping
from datetime import date, datetime, timedelta
from typing import Final, Self

from pydantic import AwareDatetime, ConfigDict, Field, TypeAdapter, ValidationError, model_validator

from vibesoar_connector_sdk.kinds.base import QueryKind, QueryParams, SnakeResultItem
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import RequestName
from vibesoar_contracts.ids import EntityId
from vibesoar_contracts.lakehouse_hunts import (
    MAX_HUNT_WINDOW_DAYS,
    MAX_ROW_ENTITIES,
    LakehouseHuntRow,
)

TIME_COLUMNS: Final = ("at", "first_seen", "last_seen")
"""The time columns a hunt row may have; ``at``, else ``first_seen``, is the row's time."""
ENTITY_SUFFIX: Final = "_id"
MAX_BASELINE_DAYS: Final = 400
"""A peer baseline covers at most this many days (the lakehouse keeps months)."""
METRIC_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"
COLUMN_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"

_COLUMN: Final = re.compile(COLUMN_PATTERN)
_ENTITY: TypeAdapter[str] = TypeAdapter(EntityId)
_COUNT: TypeAdapter[int] = TypeAdapter(int)
_TIME: TypeAdapter[datetime] = TypeAdapter(AwareDatetime)


class HuntRowError(ValueError):
    """A hunt row is not entity ids, times and a count. Names the column, never a value."""


class HuntQuery(QueryParams):
    """``lakehouse.hunt``: which template, and its typed parameters."""

    template_id: RequestName
    entity_id: EntityId
    since: AwareDatetime
    until: AwareDatetime

    @model_validator(mode="after")
    def _window(self) -> Self:
        if self.since >= self.until:
            msg = "since must be before until"
            raise ValueError(msg)
        if self.until - self.since > timedelta(days=MAX_HUNT_WINDOW_DAYS):
            msg = f"a hunt covers at most {MAX_HUNT_WINDOW_DAYS} days"
            raise ValueError(msg)
        return self


def _column_kind(name: str) -> str:
    if name in TIME_COLUMNS:
        return "time"
    if name.endswith(ENTITY_SUFFIX):
        return "entity"
    return "count"


class HuntRecord(SnakeResultItem):
    """One row of a hunt as the statement answered it (``JSON_ARRAY``: every value a
    string). Only entity-id columns, time columns and exactly one count column; at least
    one entity id and the row's time (``at`` or ``first_seen``). Nothing else passes."""

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)

    @model_validator(mode="before")
    @classmethod
    def _columns(cls, data: object) -> object:
        if not isinstance(data, Mapping):
            msg = "a hunt row is an object of columns"
            raise HuntRowError(msg)
        entities = 0
        counts = 0
        times: set[str] = set()
        for raw_name, value in data.items():
            name = str(raw_name)
            if _COLUMN.fullmatch(name) is None:
                msg = "a column name is lowercase snake case"
                raise HuntRowError(msg)
            kind = _column_kind(name)
            try:
                if kind == "entity":
                    _ENTITY.validate_python(value)
                    entities += 1
                elif kind == "time":
                    _TIME.validate_python(value)
                    times.add(name)
                else:
                    if isinstance(value, bool) or _COUNT.validate_python(value) < 0:
                        raise HuntRowError(name)
                    counts += 1
            except ValidationError:
                msg = f"column {name} is not a valid {kind}"
                raise HuntRowError(msg) from None
        if not 1 <= entities <= MAX_ROW_ENTITIES:
            msg = f"a hunt row has 1 to {MAX_ROW_ENTITIES} entity-id columns"
            raise HuntRowError(msg)
        if counts != 1:
            msg = "a hunt row has exactly one count column"
            raise HuntRowError(msg)
        if not times & {"at", "first_seen"}:
            msg = "a hunt row has its time (at or first_seen)"
            raise HuntRowError(msg)
        return data


def hunt_row(item: Mapping[str, JsonValue]) -> LakehouseHuntRow:
    """The contract row of one validated hunt record: its entity ids in column order
    (each once), its time and its count. Raises ``HuntRowError`` (column names only)."""
    try:
        HuntRecord.model_validate(item)
    except ValidationError:
        msg = "the row is not entity ids, a time and a count"
        raise HuntRowError(msg) from None
    entity_ids: list[str] = []
    at: datetime | None = None
    first_seen: datetime | None = None
    count = 0
    for name, value in item.items():
        kind = _column_kind(name)
        if kind == "entity":
            entity = _ENTITY.validate_python(value)
            if entity not in entity_ids:
                entity_ids.append(entity)
        elif name == "at":
            at = _TIME.validate_python(value)
        elif name == "first_seen":
            first_seen = _TIME.validate_python(value)
        elif kind == "count":
            count = _COUNT.validate_python(value)
    moment = at or first_seen
    if moment is None:  # pragma: no cover - HuntRecord requires it
        msg = "a hunt row has its time"
        raise HuntRowError(msg)
    return LakehouseHuntRow(entity_ids=entity_ids, at=moment, count=count)


HUNT = QueryKind(
    namespace="lakehouse", name="hunt", params_model=HuntQuery, result_model=HuntRecord
)


class PeerBaselineQuery(QueryParams):
    """``ueba.peer_baseline``: one peer group and a window of days (``until`` exclusive)."""

    peer_group_id: EntityId
    since: date
    until: date

    @model_validator(mode="after")
    def _window(self) -> Self:
        if self.since >= self.until:
            msg = "since must be before until"
            raise ValueError(msg)
        if (self.until - self.since).days > MAX_BASELINE_DAYS:
            msg = f"a baseline covers at most {MAX_BASELINE_DAYS} days"
            raise ValueError(msg)
        return self


class PeerBaseline(SnakeResultItem):
    """Per metric of a peer group: members, samples (member days) and the percentiles of
    the daily counts. Counts only; an unknown column fails the row (CG8, LY-T9)."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    peer_group_id: EntityId
    metric: str = Field(pattern=METRIC_PATTERN)
    members: int = Field(ge=0)
    samples: int = Field(ge=0)
    p50: int = Field(ge=0)
    p90: int = Field(ge=0)
    p99: int = Field(ge=0)

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not self.p50 <= self.p90 <= self.p99:
            msg = "percentiles are ordered"
            raise ValueError(msg)
        return self


PEER_BASELINE = QueryKind(
    namespace="ueba",
    name="peer_baseline",
    params_model=PeerBaselineQuery,
    result_model=PeerBaseline,
)

ACTIONS = ()
QUERIES = (HUNT, PEER_BASELINE)

__all__ = [
    "HUNT",
    "PEER_BASELINE",
    "QUERIES",
    "TIME_COLUMNS",
    "HuntQuery",
    "HuntRecord",
    "HuntRowError",
    "PeerBaseline",
    "PeerBaselineQuery",
    "hunt_row",
]
