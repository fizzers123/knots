"""Images are re-encoded (ADR 0023 A4).

:func:`reencode_image` decodes with Pillow and writes the pixels again, so EXIF and GPS data,
comments, colour profiles, extra frames and appended payloads are gone. PNG stays PNG; GIF
becomes PNG; JPEG stays JPEG; WebP becomes PNG when it has transparency, else JPEG.
It is pure and bounded: in memory only, at most 40 megapixels, checked from the header
before any pixel is decoded.
"""

import hashlib
import io
import logging
from dataclasses import dataclass

import structlog
from PIL import Image, ImageOps

from vibesoar_attachments.refusals import AttachmentRefusedError, RefusalReason
from vibesoar_attachments.sniff import JPEG, MAX_FILE_BYTES, PNG

log = structlog.get_logger("vibesoar.attachments")

MAX_IMAGE_PIXELS = 40_000_000
"""The decompression-bomb limit, ADR 0023 A4."""

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
"""Pillow warns above this and raises above twice this; the explicit check in
:func:`_reencode` refuses at exactly the limit, before decoding."""


def _keep_file_content_out_of_logs() -> None:
    """Pillow's own debug lines print decoded metadata (EXIF tag values, GPS positions, text
    chunks): file content, which must never reach a log line. Its warnings carry none."""
    logging.getLogger("PIL").setLevel(logging.WARNING)


_keep_file_content_out_of_logs()

JPEG_QUALITY = 90
_FORMATS = ("PNG", "JPEG", "GIF", "WEBP")
_PNG_MODES = frozenset({"1", "L", "LA", "P", "RGB", "RGBA", "I;16"})


@dataclass(frozen=True, slots=True)
class ReencodedImage:
    """What is stored: the new bytes, their media type, size in pixels and SHA-256 (hex)."""

    data: bytes
    media_type: str
    width: int
    height: int
    sha256: str


def reencode_image(data: bytes) -> ReencodedImage:
    """Decode a PNG, JPEG, GIF or WebP and write it again without metadata.

    Raises :class:`AttachmentRefusedError`: ``attachment_too_large`` for a file over 10 MiB
    or an image over 40 megapixels, ``attachment_type_refused`` for anything Pillow cannot
    decode as one of the four formats.
    """
    try:
        result = _reencode(data)
    except AttachmentRefusedError as refused:
        log.info(
            "attachment.refused",
            code=refused.code.value,
            reason=refused.reason.value,
            size=len(data),
        )
        raise
    log.info(
        "attachment.image_reencoded",
        media_type=result.media_type,
        size_in=len(data),
        size_out=len(result.data),
        sha256=result.sha256,
    )
    return result


def _reencode(data: bytes) -> ReencodedImage:
    """Decode, check and write the pixels again. Pillow raises many types for malformed
    input; all of them mean "refused"."""
    if not data:
        raise AttachmentRefusedError(RefusalReason.EMPTY)
    if len(data) > MAX_FILE_BYTES:
        raise AttachmentRefusedError(RefusalReason.FILE_TOO_LARGE)
    try:
        with Image.open(io.BytesIO(data), formats=_FORMATS) as source:
            width, height = source.size
            if width <= 0 or height <= 0:
                raise AttachmentRefusedError(RefusalReason.IMAGE_UNDECODABLE)
            if width * height > MAX_IMAGE_PIXELS:
                raise AttachmentRefusedError(RefusalReason.IMAGE_TOO_MANY_PIXELS)
            source_format = source.format
            _load_first_frame(source)
            pixels = _upright(source)
            output_format, frame = _prepare(pixels, source_format)
    except AttachmentRefusedError:
        raise
    except Image.DecompressionBombError:
        raise AttachmentRefusedError(RefusalReason.IMAGE_TOO_MANY_PIXELS) from None
    except Exception:
        raise AttachmentRefusedError(RefusalReason.IMAGE_UNDECODABLE) from None
    out = io.BytesIO()
    if output_format == "JPEG":
        frame.save(out, format="JPEG", quality=JPEG_QUALITY, exif=b"", icc_profile=None)
        media_type = JPEG
    else:
        frame.save(out, format="PNG", icc_profile=None)
        media_type = PNG
    encoded = out.getvalue()
    return ReencodedImage(
        data=encoded,
        media_type=media_type,
        width=frame.width,
        height=frame.height,
        sha256=hashlib.sha256(encoded).hexdigest(),
    )


def _load_first_frame(source: Image.Image) -> None:
    """The first frame only: an animated GIF, APNG or WebP keeps frame 0."""
    source.seek(0)
    source.load()


def _upright(image: Image.Image) -> Image.Image:
    """Apply the EXIF orientation to the pixels, since the EXIF block itself is dropped.
    A broken EXIF block keeps the pixels as stored."""
    try:
        return ImageOps.exif_transpose(image)
    except Exception:
        return image


def _prepare(image: Image.Image, source_format: str | None) -> tuple[str, Image.Image]:
    """The output format and a fresh image with the pixels only (empty ``info``)."""
    has_alpha = image.mode in ("RGBA", "LA", "PA") or (
        image.mode == "P" and "transparency" in image.info
    )
    if source_format == "JPEG" or (source_format == "WEBP" and not has_alpha):
        mode = image.mode if image.mode in ("L", "RGB") else "RGB"
        return "JPEG", _pixels_only(image, mode)
    if image.mode == "P" and not has_alpha:
        return "PNG", _pixels_only(image, "P")
    if image.mode in _PNG_MODES and image.mode != "P":
        return "PNG", _pixels_only(image, image.mode)
    return "PNG", _pixels_only(image, "RGBA" if has_alpha else "RGB")


def _pixels_only(image: Image.Image, mode: str) -> Image.Image:
    converted = image if image.mode == mode else image.convert(mode)
    fresh = Image.frombytes(mode, converted.size, converted.tobytes())
    if mode == "P":
        palette = converted.getpalette()
        if palette is not None:
            fresh.putpalette(palette)
    return fresh
