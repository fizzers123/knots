"""ADR 0023 A4: images are re-encoded."""

import hashlib
import io

import attachment_samples as samples
import pytest
from PIL import ExifTags, Image, PngImagePlugin

from vibesoar_attachments import (
    MAX_IMAGE_PIXELS,
    AttachmentRefusedError,
    RefusalCode,
    RefusalReason,
    reencode_image,
)

APNG_ANIMATION_CONTROL_CHUNK = b"acTL"
ROTATE_90_CLOCKWISE_TO_DISPLAY = 6
"""The EXIF orientation value that turns the stored pixels 90 degrees clockwise."""
TRUNCATED_PNG = samples.image_bytes("PNG")[:40]


def _open(data: bytes) -> Image.Image:
    image = Image.open(io.BytesIO(data))
    image.load()
    return image


@pytest.mark.parametrize("fmt", ["JPEG", "PNG", "WEBP"])
def test_exif_and_gps_are_removed(fmt: str) -> None:
    source = samples.image_bytes(fmt, exif=True)
    original = _open(source).getexif()
    assert original[ExifTags.Base.Model] == samples.CAMERA
    assert original.get_ifd(ExifTags.IFD.GPSInfo)

    result = reencode_image(source)
    image = _open(result.data)
    assert not image.getexif()
    assert not image.getexif().get_ifd(ExifTags.IFD.GPSInfo)
    assert "exif" not in image.info
    assert samples.CAMERA.encode() not in result.data
    assert b"Exif" not in result.data


def test_comments_profiles_and_text_chunks_are_removed() -> None:
    image = Image.new("RGB", (40, 30), "#123456")
    out = io.BytesIO()
    image.save(out, format="JPEG", comment=b"secret-comment", icc_profile=b"fake-icc-profile")
    result = reencode_image(out.getvalue())
    assert b"secret-comment" not in result.data
    assert "icc_profile" not in _open(result.data).info

    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "secret-text-chunk")
    out = io.BytesIO()
    image.save(out, format="PNG", pnginfo=info)
    result = reencode_image(out.getvalue())
    assert b"secret-text-chunk" not in result.data
    assert b"tEXt" not in result.data


def test_appended_payload_is_dropped() -> None:
    payload = b"PK\x03\x04appended-payload"
    result = reencode_image(samples.image_bytes("PNG") + payload)
    assert b"appended-payload" not in result.data
    assert result.data.endswith(b"IEND\xaeB`\x82")


@pytest.mark.parametrize(
    ("fmt", "mode", "media_type"),
    [
        ("PNG", "RGB", "image/png"),
        ("PNG", "RGBA", "image/png"),
        ("PNG", "L", "image/png"),
        ("PNG", "P", "image/png"),
        ("JPEG", "RGB", "image/jpeg"),
        ("JPEG", "CMYK", "image/jpeg"),
        ("GIF", "P", "image/png"),
        ("WEBP", "RGB", "image/jpeg"),
        ("WEBP", "RGBA", "image/png"),
    ],
)
def test_output_format(fmt: str, mode: str, media_type: str) -> None:
    result = reencode_image(samples.image_bytes(fmt, (64, 48), mode))
    assert result.media_type == media_type
    assert (result.width, result.height) == (64, 48)
    assert result.sha256 == hashlib.sha256(result.data).hexdigest()
    image = _open(result.data)
    assert image.format == media_type.removeprefix("image/").upper()
    assert image.size == (64, 48)


def test_animated_gif_keeps_the_first_frame_only() -> None:
    result = reencode_image(samples.animated_gif())
    assert result.media_type == "image/png"
    image = _open(result.data)
    assert not getattr(image, "is_animated", False)
    assert getattr(image, "n_frames", 1) == 1
    assert APNG_ANIMATION_CONTROL_CHUNK not in result.data


def test_exif_orientation_is_applied_to_the_pixels() -> None:
    exif = Image.Exif()
    exif[ExifTags.Base.Orientation] = ROTATE_90_CLOCKWISE_TO_DISPLAY
    out = io.BytesIO()
    Image.new("RGB", (60, 20), "red").save(out, format="JPEG", exif=exif)
    result = reencode_image(out.getvalue())
    assert (result.width, result.height) == (20, 60)


def test_bomb_is_refused_before_decoding() -> None:
    """8000 x 5001 is just over 40 megapixels; a 1-bit image compresses to a few kilobytes."""
    bomb = samples.image_bytes("PNG", (8000, 5001), "1")
    assert len(bomb) < 1024 * 1024
    with pytest.raises(AttachmentRefusedError) as caught:
        reencode_image(bomb)
    assert caught.value.code is RefusalCode.TOO_LARGE
    assert caught.value.reason is RefusalReason.IMAGE_TOO_MANY_PIXELS
    assert Image.MAX_IMAGE_PIXELS == MAX_IMAGE_PIXELS


def test_huge_bomb_beyond_pillows_own_limit_is_refused() -> None:
    bomb = samples.image_bytes("PNG", (20000, 20000), "1")
    with pytest.raises(AttachmentRefusedError) as caught:
        reencode_image(bomb)
    assert caught.value.reason is RefusalReason.IMAGE_TOO_MANY_PIXELS


def test_screenshot_stays_within_twice_its_size() -> None:
    source = samples.screenshot_png()
    result = reencode_image(source)
    assert result.media_type == "image/png"
    assert (result.width, result.height) == (1280, 800)
    assert len(result.data) <= 2 * len(source)


@pytest.mark.parametrize(
    "data",
    [
        TRUNCATED_PNG,
        b"\x89PNG\r\n\x1a\n" + bytes(64),
        samples.pdf(),
        b"GIF89a" + bytes(8),
        samples.image_bytes("JPEG")[:3] + samples.pdf(),
    ],
)
def test_undecodable_is_refused(data: bytes) -> None:
    with pytest.raises(AttachmentRefusedError) as caught:
        reencode_image(data)
    assert caught.value.code is RefusalCode.TYPE_REFUSED
    assert caught.value.reason is RefusalReason.IMAGE_UNDECODABLE


def test_empty_and_oversized_are_refused() -> None:
    with pytest.raises(AttachmentRefusedError) as caught:
        reencode_image(b"")
    assert caught.value.reason is RefusalReason.EMPTY
    with pytest.raises(AttachmentRefusedError) as caught:
        reencode_image(b"\x89PNG\r\n\x1a\n" + bytes(10 * 1024 * 1024))
    assert caught.value.code is RefusalCode.TOO_LARGE
