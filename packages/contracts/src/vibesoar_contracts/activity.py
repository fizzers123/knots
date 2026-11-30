"""Activity feed, comments with attachments (ADR 0023) and markdown preview."""

import binascii
import unicodedata
from enum import StrEnum
from typing import Final

from pydantic import (
    AwareDatetime,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import (
    ActivityFilter,
    ActivityKind,
    ActivityVisibility,
    Classification,
)
from vibesoar_contracts.ids import EntityId, Sha256Hex, Slug, TicketId, UserId, Uuid
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked
from vibesoar_contracts.tickets import MAX_MARKDOWN

MIB = 1024 * 1024
MAX_ATTACHMENT_BYTES = 10 * MIB
"""Per uploaded file, decoded (ADR 0023 A2)."""
MAX_ATTACHMENTS = 5
"""Files per comment (A2)."""
MAX_COMMENT_ATTACHMENT_BYTES = 20 * MIB
"""All files of one comment together, decoded (A2)."""
MAX_STORED_ATTACHMENT_BYTES = 2 * MAX_ATTACHMENT_BYTES
"""What is stored per file. A re-encoded image (A4) may be larger than its upload; the API
refuses one above this with ``attachment_too_large``. The database checks the same bound."""
MAX_FILE_NAME = 120
MAX_ATTACHMENT_BASE64 = 4 * -(-MAX_ATTACHMENT_BYTES // 3)
"""The base64 length of a file of exactly :data:`MAX_ATTACHMENT_BYTES`."""
MAX_SCANNER_SIGNATURE = 200

FILE_NAME_PATTERN = r"^[^/\\\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]+$"
"""No path separator, no DEL or C1 control and no invisible or bidirectional formatting
character (a right-to-left override turns ``gpj.exe`` into ``exe.jpg`` on screen). The C0
controls and ``..`` are refused by :func:`file_name_problem` (and the database), not here:
the pattern has no look-ahead, and the generated zod code may not hold C0 escapes (ESLint
``no-control-regex``)."""
BASE64_PATTERN = r"^[A-Za-z0-9+/]*={0,2}$"
"""Standard base64 (RFC 4648 section 4), no line breaks, no ``data:`` prefix. The validator
also requires whole quanta and canonical padding."""
DECLARED_MEDIA_TYPE_PATTERN = (
    r"^([a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62})?$"
)
"""The browser's ``File.type``: empty when it does not know, never with parameters."""
SCANNER_SIGNATURE_PATTERN = r"^[A-Za-z0-9._:/+\-]{1,200}$"
"""A scanner's signature name, as ``vibesoar_attachments`` keeps it (for example
``Win.Test.EICAR_HDB-1``)."""

_CONTROL_OR_FORMAT = frozenset({"Cc", "Cf"})


class AttachmentKind(StrEnum):
    """ADR 0023 A3; the same values as ``vibesoar_attachments.AttachmentKind``."""

    IMAGE = "image"
    """Re-encoded, shown inline (A4)."""
    DOCUMENT = "document"
    """Scanned before anyone can download it (A5)."""


class AttachmentScanStatus(StrEnum):
    """ADR 0023 A5. Only the worker moves a document's status (migration 0026)."""

    NOT_NEEDED = "not_needed"
    """An image: re-encoded, never scanned."""
    SCANNING = "scanning"
    CLEAN = "clean"
    INFECTED = "infected"
    """Never served; only hash, size and ``scannerSignature`` are shown."""
    FAILED = "failed"
    """Retried by the worker, then held for a platform admin."""


class AttachmentMediaType(StrEnum):
    """The media type of what is stored, sniffed from the bytes (A3) and, for an image,
    after re-encoding (A4: PNG stays PNG, the rest becomes PNG or JPEG)."""

    PNG = "image/png"
    JPEG = "image/jpeg"
    PDF = "application/pdf"
    TEXT = "text/plain"
    CSV = "text/csv"
    JSON = "application/json"
    DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"


IMAGE_MEDIA_TYPES = frozenset({AttachmentMediaType.PNG, AttachmentMediaType.JPEG})
ATTACHMENT_MEDIA_TYPES: tuple[str, ...] = tuple(t.value for t in AttachmentMediaType)
"""Every ``Content-Type`` ``getAttachment`` may answer with (without ``charset``)."""


class AttachmentRefusal(StrEnum):
    """Why a comment's file is refused or not served (the API's ``code``, ADR 0023)."""

    TYPE_REFUSED = "attachment_type_refused"
    """422: not an allowed image or document by its bytes, or name, declared type and bytes
    disagree (A3). "Comments keep screenshots and documents. Send a suspicious file to the
    sandbox from the work item instead.\""""
    TOO_LARGE = "attachment_too_large"
    """422: over 10 MiB, over 40 megapixels, or larger than 20 MiB after re-encoding."""
    REFERENCE_UNKNOWN = "attachment_reference_unknown"
    """422: the markdown names ``attachment:<name>`` without such a file (A8)."""
    SCANNER_MISSING = "attachment_scanner_missing"
    """422: no scanner is configured, so documents are refused and only images are
    accepted (A5, deny by default)."""
    NOT_AVAILABLE = "attachment_not_available"
    """409 on ``getAttachment``: a document that is not ``clean`` (A5, A7)."""


def file_name_problem(name: str) -> str | None:
    """Why ``name`` is not a valid attachment file name, or ``None``. Never echoes it."""
    if not 1 <= len(name) <= MAX_FILE_NAME:
        return f"a file name has 1 to {MAX_FILE_NAME} characters"
    if "/" in name or "\\" in name:
        return "a file name has no path separator"
    if ".." in name:
        return "a file name has no '..'"
    if any(unicodedata.category(c) in _CONTROL_OR_FORMAT for c in name):
        return "a file name has no control or formatting character"
    return None


def _file_name(value: str) -> str:
    problem = file_name_problem(value)
    if problem is not None:
        raise ValueError(problem)
    return value


class AttachmentUpload(ContractModel):
    """One file of a new comment (ADR 0023 A2). The name and the media type are hints only:
    the server sniffs the bytes and refuses a mismatch (A3)."""

    file_name: str = Field(
        min_length=1,
        max_length=MAX_FILE_NAME,
        pattern=FILE_NAME_PATTERN,
        description="Shown to readers; never logged, never in a notification or audit "
        "detail. Unique within the comment; ``attachment:<fileName>`` places it in the text.",
    )
    media_type: str = Field(
        default="",
        max_length=127,
        pattern=DECLARED_MEDIA_TYPE_PATTERN,
        description="The browser's declared type (lower case), or empty. A hint only.",
    )
    content_base64: str = Field(
        min_length=4,
        max_length=MAX_ATTACHMENT_BASE64,
        pattern=BASE64_PATTERN,
        description="The file, base64 (RFC 4648 section 4); at most 10 MiB decoded.",
    )

    @field_validator("file_name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        return _file_name(value)

    @field_validator("content_base64")
    @classmethod
    def _valid_base64(cls, value: str) -> str:
        """Canonical base64 only: unused bits are zero, so one file has exactly one encoding."""
        if len(value) % 4:
            msg = "base64 comes in whole quanta of 4 characters"
            raise ValueError(msg)
        try:
            decoded = binascii.a2b_base64(value, strict_mode=True)
        except binascii.Error:
            decoded = None
        if decoded is None or binascii.b2a_base64(decoded, newline=False).decode() != value:
            msg = "not canonical base64"
            raise ValueError(msg)
        if _decoded_size(value) > MAX_ATTACHMENT_BYTES:
            msg = f"a file has at most {MAX_ATTACHMENT_BYTES} bytes ({AttachmentRefusal.TOO_LARGE})"
            raise ValueError(msg)
        return value

    @property
    def size(self) -> int:
        """The decoded size in bytes, without decoding."""
        return _decoded_size(self.content_base64)

    def content(self) -> bytes:
        """The decoded bytes (validated already)."""
        return binascii.a2b_base64(self.content_base64, strict_mode=True)


def _decoded_size(value: str) -> int:
    return len(value) // 4 * 3 - (len(value) - len(value.rstrip("=")))


class CommentAttachment(ContractModel):
    """A stored file of a comment (ADR 0023 A6), as a reader of the comment sees it.

    Download: ``GET /tickets/{ticketId}/attachments/{id}`` (``getAttachment``). An image is
    served inline; a document only when ``clean``. Who cannot read the comment cannot read
    or list its files, and a masked CID comment hides them (NFR-07)."""

    id: Uuid
    ticket_id: TicketId
    entry_id: Uuid = Field(description="The comment (``ActivityEntry.id``) it belongs to.")
    file_name: str = Field(min_length=1, max_length=MAX_FILE_NAME, pattern=FILE_NAME_PATTERN)
    media_type: AttachmentMediaType = Field(description="Sniffed from the stored bytes.")
    kind: AttachmentKind
    size_bytes: int = Field(ge=1, le=MAX_STORED_ATTACHMENT_BYTES)
    sha256: Sha256Hex = Field(description="SHA-256 (hex) of the stored bytes.")
    width: int | None = Field(default=None, ge=1, description="Images only, in pixels.")
    height: int | None = Field(default=None, ge=1, description="Images only, in pixels.")
    scan_status: AttachmentScanStatus
    scanner_signature: str | None = Field(
        default=None,
        max_length=MAX_SCANNER_SIGNATURE,
        pattern=SCANNER_SIGNATURE_PATTERN,
        description="The scanner's signature name; only when ``infected``.",
    )
    created_by: UserId
    created_at: AwareDatetime | None = Field(
        description="When the file was stored. ``null`` exactly where its entry's "
        "``maskedFields`` names ``attachments.createdAt`` (AN-105)."
    )

    @field_validator("file_name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        return _file_name(value)

    @model_validator(mode="after")
    def _consistent(self) -> "CommentAttachment":
        image = self.kind is AttachmentKind.IMAGE
        if image != (self.media_type in IMAGE_MEDIA_TYPES):
            msg = "an image is PNG or JPEG, a document never is"
            raise ValueError(msg)
        if image != (self.width is not None and self.height is not None):
            msg = "width and height are given for an image, and only for one"
            raise ValueError(msg)
        if not image and (self.width is not None or self.height is not None):
            msg = "a document has no width or height"
            raise ValueError(msg)
        if image != (self.scan_status is AttachmentScanStatus.NOT_NEEDED):
            msg = "an image is never scanned, a document always is"
            raise ValueError(msg)
        if (self.scan_status is AttachmentScanStatus.INFECTED) != (
            self.scanner_signature is not None
        ):
            msg = "a scanner signature is given exactly for an infected document"
            raise ValueError(msg)
        return self


class ActivityEntryMaskedField(StrEnum):
    """What an activity entry masks without need to know (NFR-07, AN-083): the text of an
    entry of a ``cid`` ticket, a ``cid`` entry or one that holds CID, which reads the
    marker; in a ``cid`` context its references too (``null``); and a masked comment's
    files (empty). A withheld reference or the files are named whatever the entry held, so
    the list never tells whether a masked entry had any. ``html`` is rendered from the
    text as shown, so masked with it (:mod:`vibesoar_contracts.masked`).

    The times (AN-105): on a ticket whose ``updatedAt`` or ``closedAt`` is masked for the
    reader, every entry withholds when it was written and edited, and its files when they
    were stored (``null``), whatever its text: a system note is written when the ticket
    changes, so its time is the masked date, and every other time bounds it by its place in
    the feed. The order of the feed stays. They are named where the entry had the value."""

    TEXT_MD = "textMd"
    ENTITY_REF = "entityRef"
    EVENT_REF = "eventRef"
    ATTACHMENTS = "attachments"
    CREATED_AT = "createdAt"
    EDITED_AT = "editedAt"
    ATTACHMENTS_CREATED_AT = "attachments.createdAt"


ENTRY_TIMES: Final = frozenset(
    {
        ActivityEntryMaskedField.CREATED_AT,
        ActivityEntryMaskedField.EDITED_AT,
        ActivityEntryMaskedField.ATTACHMENTS_CREATED_AT,
    }
)
"""The times an entry withholds where its ticket's dates are masked (AN-105), with or
without its text."""


class ActivityEntry(ContractModel):
    id: Uuid
    ticket_id: TicketId
    kind: ActivityKind
    actor_id: UserId | None = Field(description="Absent for notes written by KNOTS itself.")
    via: Slug | None = Field(default=None, description="Connector or module that did the work.")
    text_md: str = Field(max_length=MAX_MARKDOWN)
    entity_ref: EntityId | None = None
    event_ref: str | None = Field(default=None, max_length=128)
    classification: Classification = Classification.INTERNAL
    visibility: ActivityVisibility = Field(
        default=ActivityVisibility.INTERNAL,
        description="Requesters see only ``requester`` entries and the state changes of "
        "their own tickets.",
    )
    contains_cid: bool = Field(
        default=False, description="True if text_md holds client identifying data (NFR-07)."
    )
    html: str = Field(
        default="",
        description="Server-rendered, sanitized HTML for this reader; references the reader "
        "may not see stay plain text (NFR-11).",
    )
    version: int = Field(default=1, ge=1)
    created_at: AwareDatetime | None = Field(
        description="When the entry was written. ``null`` exactly where ``maskedFields`` "
        "names it (AN-105); the feed keeps its order."
    )
    edited_at: AwareDatetime | None = None
    attachments: list[CommentAttachment] = Field(
        default_factory=list,
        max_length=MAX_ATTACHMENTS,
        description="Read only: the comment's files (ADR 0023), in upload order. Empty for "
        "a system note, and for a masked CID comment (NFR-07).",
        json_schema_extra={"readOnly": True},
    )
    masked_fields: list[ActivityEntryMaskedField] = Field(
        default_factory=list,
        max_length=len(ActivityEntryMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "ActivityEntry":
        unique_masked(self.masked_fields)
        named = set(self.masked_fields)
        withheld = {
            ActivityEntryMaskedField.ENTITY_REF: self.entity_ref is None,
            ActivityEntryMaskedField.EVENT_REF: self.event_ref is None,
            ActivityEntryMaskedField.ATTACHMENTS: not self.attachments
            and self.kind is ActivityKind.COMMENT,
        }
        if any(name in named and not empty for name, empty in withheld.items()):
            msg = "a withheld field of an entry is empty (files: of a comment)"
            raise ValueError(msg)
        if named - ENTRY_TIMES and ActivityEntryMaskedField.TEXT_MD not in named:
            msg = "an entry masks its text with everything else"
            raise ValueError(msg)
        _check_times(self, named)
        return self

    @model_validator(mode="after")
    def _attachments_belong_here(self) -> "ActivityEntry":
        if self.attachments and self.kind is not ActivityKind.COMMENT:
            msg = "only a comment has attachments"
            raise ValueError(msg)
        for attachment in self.attachments:
            if attachment.entry_id != self.id or attachment.ticket_id != self.ticket_id:
                msg = "an attachment belongs to its comment and its ticket"
                raise ValueError(msg)
        return self


class ActivityQuery(ContractModel):
    filter: ActivityFilter = ActivityFilter.ALL
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class CommentCreate(ContractModel):
    text_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)
    visibility: ActivityVisibility = Field(
        default=ActivityVisibility.INTERNAL,
        description="``requester`` makes the comment a reply the requester reads. "
        "A requester's own comments are always ``requester``.",
    )
    attachments: list[AttachmentUpload] = Field(
        default_factory=list,
        max_length=MAX_ATTACHMENTS,
        description="Screenshots and documents (ADR 0023): at most 5 files and 20 MiB "
        "decoded together, unique file names. They travel with the comment: one request, "
        "one audit record, one activity entry. A comment's files never change afterwards.",
    )

    @model_validator(mode="after")
    def _attachments_within_limits(self) -> "CommentCreate":
        names = [a.file_name for a in self.attachments]
        if len(set(names)) != len(names):
            msg = "the file names of a comment are unique"
            raise ValueError(msg)
        if sum(a.size for a in self.attachments) > MAX_COMMENT_ATTACHMENT_BYTES:
            msg = (
                f"a comment's files have at most {MAX_COMMENT_ATTACHMENT_BYTES} bytes together "
                f"({AttachmentRefusal.TOO_LARGE})"
            )
            raise ValueError(msg)
        return self

    @model_serializer(mode="wrap")
    def _omit_no_attachments(self, handler: SerializerFunctionWrapHandler) -> object:
        """A comment without files serializes exactly as before ADR 0023."""
        data: object = handler(self)
        if isinstance(data, dict) and not self.attachments:
            data.pop("attachments", None)
        return data


class CommentUpdate(ContractModel):
    """Changes the text only: a comment's attachments are never added, replaced or removed
    (ADR 0023 A2)."""

    text_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)


class MarkdownPreviewRequest(ContractModel):
    text_md: str = Field(max_length=MAX_MARKDOWN)
    ticket_id: TicketId | None = Field(
        default=None, description="Resolves references as seen from this ticket."
    )


class MarkdownPreviewResponse(ContractModel):
    html: str = Field(description="Sanitized HTML, identical to what is stored.")


def _check_times(entry: ActivityEntry, named: set[ActivityEntryMaskedField]) -> None:
    """A time is ``null`` exactly where ``maskedFields`` names it (AN-105): a withheld time
    carries no value, and no other time is missing. ``editedAt`` and the files' times are
    named only where the entry has them."""
    if named & ENTRY_TIMES and ActivityEntryMaskedField.CREATED_AT not in named:
        msg = "an entry withholds its times together"
        raise ValueError(msg)
    if (entry.created_at is None) != (ActivityEntryMaskedField.CREATED_AT in named):
        msg = "createdAt is null exactly where maskedFields names it"
        raise ValueError(msg)
    if ActivityEntryMaskedField.EDITED_AT in named and entry.edited_at is not None:
        msg = "a withheld editedAt is null"
        raise ValueError(msg)
    files_withheld = ActivityEntryMaskedField.ATTACHMENTS_CREATED_AT in named
    if files_withheld and not entry.attachments:
        msg = "a withheld attachments.createdAt is one the entry's files have"
        raise ValueError(msg)
    if any((f.created_at is None) != files_withheld for f in entry.attachments):
        msg = "a file's createdAt is null exactly where maskedFields names it"
        raise ValueError(msg)
