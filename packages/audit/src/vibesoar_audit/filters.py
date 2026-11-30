"""The export filter (AN-068): narrow an export to the records a reviewer asks for.

A filter only chooses which records leave. Each record keeps its stored hash and
``prevHash``, so a filtered export is checked record by record against the chain (see
:mod:`vibesoar_audit.manifest`), never by a weaker check.

The same filter runs in two places that must agree: as SQL in the database (:meth:`where`)
and in Python on a record read back from a file (:meth:`matches`), so a reviewer can prove
that every record of a filtered file matches the filter its signed manifest names.

``kind=read`` is every sensitive read: an action ending in ``read`` after ``.`` or ``_``
(the convention of ``e2e/src/readGuard.ts``: ``ticket.read``, ``insider.file_read``,
``ticket.breach_assessment_read``) and the audit log's and the breach register's own
reads, whose verbs are not ``read`` (:data:`OWN_READ_ACTIONS`).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import ColumnElement, Select, and_, or_, true

from vibesoar_audit.chain import ChainFields, format_timestamp
from vibesoar_contracts.audit import AuditActionKind, AuditExportQuery
from vibesoar_db.models import AuditRecord as AuditRow

READ_ACTION_PATTERN = r"(^|[._])read$"
"""POSIX and Python regular expression; both engines read it the same way."""
_READ_ACTION = re.compile(READ_ACTION_PATTERN)

OWN_READ_ACTIONS: frozenset[str] = frozenset(
    {
        "audit_log.searched",
        "audit_log.exported",
        "audit_log.verified",
        "audit_log.export_verified",
        "breach_register.exported",
    }
)
"""Sensitive reads whose verb is not ``read``: the audit log's own search, export and
checks, and the personal-data breach register's export (ADR 0028 PD4)."""


def is_read_action(action: str) -> bool:
    return action in OWN_READ_ACTIONS or _READ_ACTION.search(action) is not None


class FilterError(ValueError):
    """A filter that cannot be used, for example ``until`` not after ``since``."""


class _FilterJson(BaseModel):
    """A filter read back from a manifest line (an untrusted boundary)."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    kind: AuditActionKind | None = None
    action: str | None = Field(default=None, min_length=1, max_length=100)
    resource: str | None = Field(default=None, min_length=1, max_length=256)
    resource_prefix: str | None = Field(
        default=None, alias="resourcePrefix", min_length=1, max_length=256
    )
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None


@dataclass(frozen=True)
class ExportFilter:
    """Every field narrows; an empty filter keeps every record."""

    kind: AuditActionKind | None = None
    action: str | None = None
    resource: str | None = None
    """Exact resource, for example ``ticket:SEC-INC-48213``."""
    resource_prefix: str | None = None
    since: datetime | None = None
    """At or after (inclusive)."""
    until: datetime | None = None
    """Before (exclusive)."""

    def __post_init__(self) -> None:
        for name, value in (("since", self.since), ("until", self.until)):
            if value is not None and value.tzinfo is None:
                msg = f"{name} must be timezone aware"
                raise FilterError(msg)
        if self.since is not None and self.until is not None and self.until <= self.since:
            msg = "until must be later than since"
            raise FilterError(msg)
        for name, text in (
            ("action", self.action),
            ("resource", self.resource),
            ("resource prefix", self.resource_prefix),
        ):
            if text is not None and not text:
                msg = f"the {name} must not be empty"
                raise FilterError(msg)

    @property
    def empty(self) -> bool:
        return self == ExportFilter()

    def to_json(self) -> dict[str, JsonValue]:
        """The filter as camelCase JSON, only the fields that are set (for records)."""
        out: dict[str, JsonValue] = {}
        if self.kind is not None:
            out["kind"] = self.kind.value
        if self.action is not None:
            out["action"] = self.action
        if self.resource is not None:
            out["resource"] = self.resource
        if self.resource_prefix is not None:
            out["resourcePrefix"] = self.resource_prefix
        if self.since is not None:
            out["since"] = format_timestamp(self.since)
        if self.until is not None:
            out["until"] = format_timestamp(self.until)
        return out

    @classmethod
    def from_json(cls, value: Mapping[str, JsonValue]) -> "ExportFilter":
        try:
            parsed = _FilterJson.model_validate(dict(value))
        except ValidationError:
            msg = "not a valid export filter"
            raise FilterError(msg) from None
        return cls(
            kind=parsed.kind,
            action=parsed.action,
            resource=parsed.resource,
            resource_prefix=parsed.resource_prefix,
            since=parsed.since,
            until=parsed.until,
        )

    @classmethod
    def from_query(cls, query: AuditExportQuery) -> "ExportFilter":
        """The filter fields of the API export's query."""
        return cls(
            kind=query.kind,
            action=query.action,
            resource=query.resource,
            resource_prefix=query.resource_prefix,
            since=query.since,
            until=query.until,
        )

    def matches(self, fields: ChainFields) -> bool:
        """The Python twin of :meth:`clause`, for records read back from a file."""
        if self.kind is AuditActionKind.READ and not is_read_action(fields.action):
            return False
        if self.action is not None and fields.action != self.action:
            return False
        if self.resource is not None and fields.resource != self.resource:
            return False
        if self.resource_prefix is not None and not fields.resource.startswith(
            self.resource_prefix
        ):
            return False
        if self.since is not None and fields.at < self.since:
            return False
        return not (self.until is not None and fields.at >= self.until)

    def clause(self) -> ColumnElement[bool]:
        """The filter as one SQL condition on ``audit_log``."""
        conditions: list[ColumnElement[bool]] = []
        if self.kind is AuditActionKind.READ:
            conditions.append(
                or_(
                    AuditRow.action.regexp_match(READ_ACTION_PATTERN),
                    AuditRow.action.in_(sorted(OWN_READ_ACTIONS)),
                )
            )
        if self.action is not None:
            conditions.append(AuditRow.action == self.action)
        if self.resource is not None:
            conditions.append(AuditRow.resource == self.resource)
        if self.resource_prefix is not None:
            conditions.append(AuditRow.resource.startswith(self.resource_prefix, autoescape=True))
        if self.since is not None:
            conditions.append(AuditRow.at >= self.since)
        if self.until is not None:
            conditions.append(AuditRow.at < self.until)
        return and_(true(), *conditions)

    def where(self, stmt: Select[AuditRow]) -> Select[AuditRow]:
        return stmt if self.empty else stmt.where(self.clause())
