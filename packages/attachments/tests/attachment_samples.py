"""Sample files, generated in code: no file from the internet, no real data.

The EICAR test string is assembled from pieces at run time, so this file is not itself an
EICAR file (antivirus on developer machines would quarantine it).
"""

import io
import zipfile

from PIL import ExifTags, Image, ImageDraw

DOCX_MAIN = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
DOCM_MAIN = "application/vnd.ms-word.document.macroEnabled.main+xml"
XLSX_MAIN = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
PPTX_MAIN = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"

GPS = {1: "N", 2: (47.0, 21.0, 0.0), 3: "E", 4: (8.0, 32.0, 0.0)}
"""A fictional position: the lake front in Zurich."""
CAMERA = "Example Camera 7"
"""A fictional camera."""


def eicar() -> bytes:
    pieces = ["X5O!P%@AP[4", "\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*"]
    return "".join(pieces).encode("ascii")


def exif_with_gps() -> Image.Exif:
    exif = Image.Exif()
    exif[ExifTags.Base.Model] = CAMERA
    exif.get_ifd(ExifTags.IFD.GPSInfo).update(GPS)
    return exif


HALF_TRANSPARENT_BLUE = (51, 102, 204, 128)
"""Half transparent, so the alpha channel is kept."""


def image_bytes(
    fmt: str,
    size: tuple[int, int] = (64, 48),
    mode: str = "RGB",
    *,
    exif: bool = False,
) -> bytes:
    fill: str | int | tuple[int, int, int, int] = "#3366cc"
    if mode == "1":
        fill = 1
    elif mode == "RGBA":
        fill = HALF_TRANSPARENT_BLUE
    image = Image.new(mode, size, fill)
    if mode in ("RGB", "RGBA"):
        ImageDraw.Draw(image).rectangle((4, 4, size[0] // 2, size[1] // 2), fill="#ffcc00")
    out = io.BytesIO()
    if exif:
        image.save(out, format=fmt, exif=exif_with_gps())
    else:
        image.save(out, format=fmt)
    return out.getvalue()


def animated_gif() -> bytes:
    frames = [Image.new("P", (20, 20), index) for index in (1, 2, 3)]
    out = io.BytesIO()
    frames[0].save(out, format="GIF", save_all=True, append_images=frames[1:], duration=100)
    return out.getvalue()


def screenshot_png() -> bytes:
    """A console screenshot as an analyst pastes it: flat panels, rules and text."""
    image = Image.new("RGB", (1280, 800), "#f4f5f7")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1280, 48), fill="#1f2937")
    draw.rectangle((0, 48, 240, 800), fill="#e5e7eb")
    for row in range(30):
        y = 70 + row * 24
        draw.rectangle((260, y, 1260, y + 20), fill="#ffffff" if row % 2 else "#f9fafb")
        draw.text(
            (270, y + 4), f"2026-11-06 14:{row:02d} LAPTOP-ZH-0412 203.0.113.47 blocked", "#111"
        )
    out = io.BytesIO()
    image.save(out, format="PNG")
    return out.getvalue()


def pdf() -> bytes:
    return (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )


ZIP_ENTRY_TIME = (2026, 11, 6, 14, 32, 0)
"""BD-008: a fixed entry time instead of the clock's. The bytes are part of the test ids of
``test_sniff``, and every pytest-xdist worker must collect the same ids."""


def zip_bytes(entries: dict[str, bytes], comment: bytes = b"") -> bytes:
    """A zip whose entries carry what ``writestr(name, ...)`` sets, with the fixed time."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            entry = zipfile.ZipInfo(name, date_time=ZIP_ENTRY_TIME)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, content)
        archive.comment = comment
    return out.getvalue()


def content_types(main: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/main.xml" ContentType="{main}"/>'
        "</Types>"
    ).encode()


def ooxml(main: str, part: str, extra: dict[str, bytes] | None = None) -> bytes:
    entries = {"[Content_Types].xml": content_types(main), "_rels/.rels": b"<Relationships/>"}
    entries[part] = b"<document/>"
    entries.update(extra or {})
    return zip_bytes(entries)


def docx() -> bytes:
    return ooxml(DOCX_MAIN, "word/document.xml")


def xlsx() -> bytes:
    return ooxml(XLSX_MAIN, "xl/workbook.xml")


def pptx() -> bytes:
    return ooxml(PPTX_MAIN, "ppt/presentation.xml")


def docm() -> bytes:
    return ooxml(DOCM_MAIN, "word/document.xml", {"word/vbaProject.bin": b"\xd0\xcf\x11\xe0"})


def docx_with_vba() -> bytes:
    """Declared as a plain docx, but holding a VBA project."""
    return ooxml(DOCX_MAIN, "word/document.xml", {"word/vbaProject.bin": b"\xd0\xcf\x11\xe0"})


def pe_executable() -> bytes:
    header = bytearray(128)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (64).to_bytes(4, "little")
    header[64:68] = b"PE\x00\x00"
    return bytes(header)


def elf_executable() -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + bytes(56)


def legacy_doc() -> bytes:
    return b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504)


def seven_zip() -> bytes:
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(24)
