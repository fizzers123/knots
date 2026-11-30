"""Audit trail endpoints (VS-012): search, export and verify of the hash-chained log.

``vibesoar_audit`` uses the enums defined here, so the wire values and the chained
values are the same.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue

HASH_PATTERN = r"^[0-9a-f]{64}$"
EXPORT_MAX = 10_000


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"


class AuditBreakReason(StrEnum):
    SEQ_GAP = "seq_gap"
    """A record is missing or out of order."""
    PREV_HASH_MISMATCH = "prev_hash_mismatch"
    """The record does not point at the hash of its predecessor."""
    HASH_MISMATCH = "hash_mismatch"
    """The stored hash does not match the record's content."""
    MALFORMED = "malformed"
    """The row cannot be read as a record, for example an invalid outcome or details."""


class AuditExportFormat(StrEnum):
    JSONL = "jsonl"
    SYSLOG = "syslog"


class AuditRecord(ContractModel):
    seq: int = Field(ge=1)
    at: AwareDatetime
    actor_id: str | None = None
    action: str
    resource: str
    outcome: AuditOutcome
    source_ip: str | None = None
    details: dict[str, JsonValue] = Field(default_factory=dict)
    prev_hash: str = Field(pattern=HASH_PATTERN)
    hash: str = Field(pattern=HASH_PATTERN)


class AuditQuery(ContractModel):
    """Search filters. Results are newest first; ``cursor`` is opaque."""

    actor_id: str | None = Field(default=None, min_length=1, max_length=64)
    action: str | None = Field(default=None, min_length=1, max_length=100)
    resource: str | None = Field(default=None, min_length=1, max_length=256)
    """Exact resource, for example ``ticket:SEC-INC-48213``."""
    resource_prefix: str | None = Field(default=None, min_length=1, max_length=256)
    """Resource prefix, for example ``ticket:`` for every ticket."""
    outcome: AuditOutcome | None = None
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None
    cursor: str | None = Field(default=None, pattern=r"^[1-9][0-9]{0,18}$")
    limit: int = Field(default=50, ge=1, le=200)


class AuditActionKind(StrEnum):
    """A kind of audit action an export can be narrowed to (AN-068)."""

    READ = "read"
    """Sensitive reads: an action ending in ``read`` after ``.`` or ``_`` (``ticket.read``,
    ``insider.file_read``), and the audit log's and the breach register's own reads
    (``audit_log.searched``, ``.exported``, ``.verified``, ``breach_register.exported``)."""


class AuditExportQuery(ContractModel):
    """One page of the export, in ``seq`` order.

    The filter fields only narrow which records are exported; every record keeps its
    stored hash and ``prevHash``, so the page can be checked against the chain.
    """

    format: AuditExportFormat = AuditExportFormat.JSONL
    from_seq: int = Field(default=1, ge=1)
    to_seq: int | None = Field(default=None, ge=1)
    limit: int = Field(default=EXPORT_MAX, ge=1, le=EXPORT_MAX)
    kind: AuditActionKind | None = None
    action: str | None = Field(default=None, min_length=1, max_length=100)
    resource: str | None = Field(default=None, min_length=1, max_length=256)
    """Exact resource, for example ``ticket:SEC-INC-48213``."""
    resource_prefix: str | None = Field(default=None, min_length=1, max_length=256)
    """Resource prefix, for example ``insider_case:`` for every insider case."""
    since: AwareDatetime | None = None
    """Records at or after this time."""
    until: AwareDatetime | None = None
    """Records before this time."""

    @model_validator(mode="after")
    def _range(self) -> "AuditExportQuery":
        if self.to_seq is not None and self.to_seq < self.from_seq:
            msg = "toSeq must not be smaller than fromSeq"
            raise ValueError(msg)
        if self.since is not None and self.until is not None and self.until <= self.since:
            msg = "until must be later than since"
            raise ValueError(msg)
        return self


class BrokenLink(ContractModel):
    seq: int
    reason: AuditBreakReason
    expected: str
    found: str


class VerifyReport(ContractModel):
    ok: bool
    checked: int
    head_seq: int
    head_hash: str
    broken: BrokenLink | None = None
