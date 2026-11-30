"""Typed refusals (ADR 0023 A2 to A5).

A refusal carries a wire code (the ``code`` of the API's problem response) and a reason from
a closed set. Both are safe to log: neither ever holds a file name or a byte of content.
"""

from enum import StrEnum


class RefusalCode(StrEnum):
    """The refusal codes of ADR 0023 that this package raises."""

    TYPE_REFUSED = "attachment_type_refused"
    TOO_LARGE = "attachment_too_large"


class RefusalReason(StrEnum):
    """Why a file was refused. A closed set, so a log line can never carry content."""

    EMPTY = "empty"
    FILE_TOO_LARGE = "file_too_large"
    IMAGE_TOO_MANY_PIXELS = "image_too_many_pixels"
    IMAGE_UNDECODABLE = "image_undecodable"
    EXECUTABLE = "executable"
    SCRIPT = "script"
    ARCHIVE = "archive"
    MARKUP = "markup"
    RICH_TEXT = "rich_text"
    MACRO_OFFICE = "macro_office"
    LEGACY_OFFICE = "legacy_office"
    OFFICE_MALFORMED = "office_malformed"
    PDF_MALFORMED = "pdf_malformed"
    PDF_TRAILING_DATA = "pdf_trailing_data"
    TEXT_NUL_BYTES = "text_nul_bytes"
    TEXT_NOT_UTF8 = "text_not_utf8"
    NAME_MISMATCH = "name_mismatch"
    DECLARED_TYPE_MISMATCH = "declared_type_mismatch"
    UNRECOGNISED = "unrecognised"


_TOO_LARGE = frozenset({RefusalReason.FILE_TOO_LARGE, RefusalReason.IMAGE_TOO_MANY_PIXELS})


class AttachmentRefusedError(Exception):
    """A file this package will not accept. ``str()`` is safe to log."""

    def __init__(self, reason: RefusalReason) -> None:
        self.reason = reason
        self.code = RefusalCode.TOO_LARGE if reason in _TOO_LARGE else RefusalCode.TYPE_REFUSED
        super().__init__(f"{self.code.value}: {reason.value}")
