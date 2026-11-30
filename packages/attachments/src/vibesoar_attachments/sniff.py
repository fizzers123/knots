"""Allowed by content, not by name (ADR 0023 A3).

:func:`sniff` reads the magic bytes and decides the kind and the real media type. The file
name and the browser's media type are hints only: a mismatch with the sniffed type is refused.
It is pure and bounded: no temp files, no extraction to disk. An OOXML file is read from
memory as a zip (central directory, limited entry count and name length, and only
``[Content_Types].xml`` decompressed, with a size cap).
"""

import io
import zipfile
from dataclasses import dataclass
from enum import StrEnum

import structlog

from vibesoar_attachments.refusals import AttachmentRefusedError, RefusalReason

log = structlog.get_logger("vibesoar.attachments")

MAX_FILE_BYTES = 10 * 1024 * 1024
"""Per file, ADR 0023 A2."""

MAX_ZIP_ENTRIES = 5000
MAX_ZIP_NAME_BYTES = 512
MAX_CONTENT_TYPES_BYTES = 1024 * 1024
_MARKUP_PROBE_BYTES = 1024


class AttachmentKind(StrEnum):
    """The two kinds of ADR 0023 A3 (the values of the contracts' ``AttachmentKind``)."""

    IMAGE = "image"
    DOCUMENT = "document"


@dataclass(frozen=True, slots=True)
class Sniffed:
    """The result of :func:`sniff`: the kind and the real media type."""

    kind: AttachmentKind
    media_type: str


PNG = "image/png"
JPEG = "image/jpeg"
GIF = "image/gif"
WEBP = "image/webp"
PDF = "application/pdf"
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
TEXT = "text/plain"
CSV = "text/csv"
JSON = "application/json"

IMAGE_TYPES = frozenset({PNG, JPEG, GIF, WEBP})

_EXTENSIONS: dict[str, frozenset[str]] = {
    PNG: frozenset({"png"}),
    JPEG: frozenset({"jpg", "jpeg"}),
    GIF: frozenset({"gif"}),
    WEBP: frozenset({"webp"}),
    PDF: frozenset({"pdf"}),
    DOCX: frozenset({"docx"}),
    XLSX: frozenset({"xlsx"}),
    PPTX: frozenset({"pptx"}),
}
"""Per sniffed media type: the file name extensions that match it."""
_DECLARED: dict[str, frozenset[str]] = {
    PNG: frozenset({PNG}),
    JPEG: frozenset({JPEG, "image/jpg", "image/pjpeg"}),
    GIF: frozenset({GIF}),
    WEBP: frozenset({WEBP}),
    PDF: frozenset({PDF, "application/x-pdf"}),
    DOCX: frozenset({DOCX}),
    XLSX: frozenset({XLSX}),
    PPTX: frozenset({PPTX}),
    TEXT: frozenset({TEXT, "text/x-log"}),
    CSV: frozenset({CSV, TEXT, "application/csv", "text/x-csv", "application/vnd.ms-excel"}),
    JSON: frozenset({JSON, TEXT, "text/json"}),
}
"""Per sniffed media type: the declared types that match it."""
_TEXT_EXTENSIONS: dict[str, str] = {
    "txt": TEXT,
    "log": TEXT,
    "csv": CSV,
    "json": JSON,
    "eml": TEXT,
}
"""Text has no magic: the extension decides its media type. A mail is kept as text (A3)."""
_EML_DECLARED = frozenset({"message/rfc822", TEXT})
_NO_HINT = frozenset({"", "application/octet-stream"})
"""A browser that does not know the type sends nothing or this; neither is a hint."""

_OOXML_MAIN: dict[str, str] = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml": DOCX,
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml": XLSX,
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml": PPTX,
}
_OOXML_ACTIVE_NAMES = ("vbaproject.bin", "vbadata.xml")
"""Parts and content types that carry code: VBA, Excel 4.0 macro sheets, ActiveX controls."""
_OOXML_ACTIVE_FOLDERS = ("macrosheets/", "activex/")
_OOXML_ACTIVE_TYPES = ("macroenabled", "vbaproject", "macrosheet", "activex")

_PE_MAGIC = b"MZ"
"""Windows PE: .exe, .dll, .scr."""
_ELF_MAGIC = b"\x7fELF"
_MACH_O_MAGIC = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
)
_MACH_O_UNIVERSAL_OR_JAVA_CLASS_MAGIC = b"\xca\xfe\xba\xbe"
_WEBASSEMBLY_MAGIC = b"\x00asm"
_ANDROID_DEX_MAGIC = b"dex\n"
_EXECUTABLE_MAGIC = (
    _PE_MAGIC,
    _ELF_MAGIC,
    *_MACH_O_MAGIC,
    _MACH_O_UNIVERSAL_OR_JAVA_CLASS_MAGIC,
    _WEBASSEMBLY_MAGIC,
    _ANDROID_DEX_MAGIC,
)
_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_RAR_MAGIC = b"Rar!\x1a\x07"
_GZIP_MAGIC = b"\x1f\x8b"
_BZIP2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_CABINET_MAGIC = b"MSCF"
_EMPTY_ZIP_MAGIC = b"PK\x05\x06"
_SPANNED_ZIP_MAGIC = b"PK\x07\x08"
_ARCHIVE_MAGIC = (
    _7Z_MAGIC,
    _RAR_MAGIC,
    _GZIP_MAGIC,
    _BZIP2_MAGIC,
    _XZ_MAGIC,
    _ZSTD_MAGIC,
    _CABINET_MAGIC,
    _EMPTY_ZIP_MAGIC,
    _SPANNED_ZIP_MAGIC,
)
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGIC = b"PK\x03\x04"
_EOCD_MAGIC = b"PK\x05\x06"
_EOCD_SIZE = 22
_MARKUP_STARTS = (b"<",)
_MARKUP_SIGNS = (b"<!doctype", b"<html", b"<svg", b"<?xml", b"<script", b"<body", b"<iframe")
_BOM = b"\xef\xbb\xbf"


def sniff(data: bytes, file_name: str, declared_type: str | None) -> Sniffed:
    """The kind and the real media type of ``data``, or :class:`AttachmentRefusedError`.

    ``file_name`` and ``declared_type`` are hints: the name's extension must belong to the
    sniffed type, and a declared type other than none or ``application/octet-stream`` must
    match it. Neither is ever logged.
    """
    try:
        media_type = _sniff_content(data, _extension(file_name))
        _check_hints(media_type, file_name, declared_type)
    except AttachmentRefusedError as refused:
        log.info(
            "attachment.refused",
            code=refused.code.value,
            reason=refused.reason.value,
            size=len(data),
        )
        raise
    kind = AttachmentKind.IMAGE if media_type in IMAGE_TYPES else AttachmentKind.DOCUMENT
    return Sniffed(kind=kind, media_type=media_type)


def _extension(file_name: str) -> str:
    stem, dot, extension = file_name.rpartition(".")
    if not dot or not stem:
        return ""
    return extension.lower()


def _sniff_content(data: bytes, extension: str) -> str:
    if not data:
        raise AttachmentRefusedError(RefusalReason.EMPTY)
    if len(data) > MAX_FILE_BYTES:
        raise AttachmentRefusedError(RefusalReason.FILE_TOO_LARGE)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return PNG
    if data.startswith(b"\xff\xd8\xff"):
        return JPEG
    if data.startswith((b"GIF87a", b"GIF89a")):
        return GIF
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return WEBP
    if data.startswith(b"%PDF-"):
        _check_pdf(data)
        return PDF
    if data.startswith(_ZIP_MAGIC):
        return _sniff_ooxml(data)
    if data.startswith(_OLE_MAGIC):
        raise AttachmentRefusedError(RefusalReason.LEGACY_OFFICE)
    if data.startswith(_EXECUTABLE_MAGIC):
        raise AttachmentRefusedError(RefusalReason.EXECUTABLE)
    if data.startswith(_ARCHIVE_MAGIC) or data[257:262] == b"ustar":
        raise AttachmentRefusedError(RefusalReason.ARCHIVE)
    return _sniff_text(data, extension)


def _check_pdf(data: bytes) -> None:
    end = data.rfind(b"%%EOF")
    if end < 0:
        raise AttachmentRefusedError(RefusalReason.PDF_MALFORMED)
    if data[end + len(b"%%EOF") :].strip(b" \t\r\n"):
        raise AttachmentRefusedError(RefusalReason.PDF_TRAILING_DATA)


def _sniff_ooxml(data: bytes) -> str:
    """The Office media type of an OOXML package. The end-of-central-directory record must
    close the file, with no comment: nothing may hide after it, and nothing before the first
    local header (checked by the caller). A plain zip, a template or a macro-free but unknown
    package is not on the list."""
    if len(data) < _EOCD_SIZE or data[-_EOCD_SIZE : -_EOCD_SIZE + 4] != _EOCD_MAGIC:
        raise AttachmentRefusedError(RefusalReason.ARCHIVE)
    if data[-2:] != b"\x00\x00":
        raise AttachmentRefusedError(RefusalReason.ARCHIVE)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise AttachmentRefusedError(RefusalReason.ARCHIVE)
            names: set[str] = set()
            for entry in entries:
                name = entry.filename
                if len(name.encode()) > MAX_ZIP_NAME_BYTES or name in names:
                    raise AttachmentRefusedError(RefusalReason.OFFICE_MALFORMED)
                names.add(name)
                lowered = name.lower()
                if lowered.rsplit("/", 1)[-1] in _OOXML_ACTIVE_NAMES or any(
                    folder in lowered for folder in _OOXML_ACTIVE_FOLDERS
                ):
                    raise AttachmentRefusedError(RefusalReason.MACRO_OFFICE)
            content_types = archive.NameToInfo.get("[Content_Types].xml")
            if content_types is None:
                raise AttachmentRefusedError(RefusalReason.ARCHIVE)
            if min(entry.header_offset for entry in entries) != 0:
                raise AttachmentRefusedError(RefusalReason.OFFICE_MALFORMED)
            if content_types.file_size > MAX_CONTENT_TYPES_BYTES:
                raise AttachmentRefusedError(RefusalReason.OFFICE_MALFORMED)
            with archive.open(content_types) as stream:
                raw = stream.read(MAX_CONTENT_TYPES_BYTES + 1)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, ValueError, OSError):
        raise AttachmentRefusedError(RefusalReason.ARCHIVE) from None
    if len(raw) > MAX_CONTENT_TYPES_BYTES:
        raise AttachmentRefusedError(RefusalReason.OFFICE_MALFORMED)
    try:
        declared = raw.decode("utf-8").lower()
    except UnicodeDecodeError:
        raise AttachmentRefusedError(RefusalReason.OFFICE_MALFORMED) from None
    if any(marker in declared for marker in _OOXML_ACTIVE_TYPES):
        raise AttachmentRefusedError(RefusalReason.MACRO_OFFICE)
    found = {media for main, media in _OOXML_MAIN.items() if main in declared}
    if len(found) != 1:
        raise AttachmentRefusedError(RefusalReason.ARCHIVE)
    return found.pop()


def _sniff_text(data: bytes, extension: str) -> str:
    if b"\x00" in data:
        raise AttachmentRefusedError(RefusalReason.TEXT_NUL_BYTES)
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise AttachmentRefusedError(RefusalReason.TEXT_NOT_UTF8) from None
    head = data.removeprefix(_BOM).lstrip()
    if head.startswith((b"#!", b"%!")):
        raise AttachmentRefusedError(RefusalReason.SCRIPT)
    if head.startswith(b"{\\rtf"):
        raise AttachmentRefusedError(RefusalReason.RICH_TEXT)
    probe = head[:_MARKUP_PROBE_BYTES].lower()
    if head.startswith(_MARKUP_STARTS) or any(sign in probe for sign in _MARKUP_SIGNS):
        raise AttachmentRefusedError(RefusalReason.MARKUP)
    media_type = _TEXT_EXTENSIONS.get(extension)
    if media_type is None:
        raise AttachmentRefusedError(RefusalReason.NAME_MISMATCH)
    return media_type


def _check_hints(media_type: str, file_name: str, declared_type: str | None) -> None:
    extension = _extension(file_name)
    if media_type in _EXTENSIONS and extension not in _EXTENSIONS[media_type]:
        raise AttachmentRefusedError(RefusalReason.NAME_MISMATCH)
    declared = (declared_type or "").split(";", 1)[0].strip().lower()
    if declared in _NO_HINT:
        return
    allowed = _EML_DECLARED if extension == "eml" else _DECLARED[media_type]
    if declared not in allowed:
        raise AttachmentRefusedError(RefusalReason.DECLARED_TYPE_MISMATCH)
