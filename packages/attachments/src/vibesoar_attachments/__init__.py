"""Comment attachments (ADR 0023): sniff by content, re-encode images, scan documents.

Pure and bounded: :func:`sniff` and :func:`reencode_image` run synchronously inside a request
and never touch the disk; :class:`AttachmentScanner` is async and runs in the worker. Log
lines and refusals carry codes, kinds, sizes and hashes, never a file name or content.
"""

from vibesoar_attachments.images import MAX_IMAGE_PIXELS, ReencodedImage, reencode_image
from vibesoar_attachments.refusals import AttachmentRefusedError, RefusalCode, RefusalReason
from vibesoar_attachments.removal import AttachmentHeldError, HoldKind, HoldLookup, ensure_removable
from vibesoar_attachments.scanner import (
    AttachmentScanner,
    ClamdAddress,
    ClamdScanner,
    MockScanner,
    ScanFailure,
    ScanOutcome,
    ScanResult,
)
from vibesoar_attachments.settings import (
    AttachmentSettings,
    AttachmentSettingsError,
    ScannerKind,
    build_scanner,
    load_settings,
)
from vibesoar_attachments.sniff import MAX_FILE_BYTES, AttachmentKind, Sniffed, sniff

__all__ = [
    "MAX_FILE_BYTES",
    "MAX_IMAGE_PIXELS",
    "AttachmentHeldError",
    "AttachmentKind",
    "AttachmentRefusedError",
    "AttachmentScanner",
    "AttachmentSettings",
    "AttachmentSettingsError",
    "ClamdAddress",
    "ClamdScanner",
    "HoldKind",
    "HoldLookup",
    "MockScanner",
    "ReencodedImage",
    "RefusalCode",
    "RefusalReason",
    "ScanFailure",
    "ScanOutcome",
    "ScanResult",
    "ScannerKind",
    "Sniffed",
    "build_scanner",
    "ensure_removable",
    "load_settings",
    "reencode_image",
    "sniff",
]
