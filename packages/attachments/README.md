# vibesoar-attachments

Screenshots and files in comments ([ADR 0023](../../docs/adr/0023-attachments-in-comments.md)):
sniff by content, re-encode images, scan documents. The API calls `sniff` and
`reencode_image` synchronously inside `create_comment` (AT-003); the worker calls the
`AttachmentScanner` (AT-004).

```python
from vibesoar_attachments import (
    AttachmentKind,
    AttachmentRefusedError,
    build_scanner,
    load_settings,
    reencode_image,
    sniff,
)

try:
    sniffed = sniff(data, upload.file_name, upload.media_type)  # Sniffed(kind, media_type)
    if sniffed.kind is AttachmentKind.IMAGE:
        image = reencode_image(data)  # ReencodedImage(data, media_type, width, height, sha256)
except AttachmentRefusedError as refused:
    ...  # refused.code: attachment_type_refused | attachment_too_large; refused.reason

scanner = build_scanner(load_settings())  # None when VIBESOAR_ATTACHMENT_SCANNER=none
result = await scanner.scan(document)  # ScanResult(outcome, signature, failure)
```

## Allowed by content (A3)

`sniff(data, file_name, declared_type)` reads magic bytes. The name's extension must belong to
the sniffed type, and a declared type must match it (none and `application/octet-stream`
are no hint). Everything not in this table is refused.

| Sniffed | Media type | Extensions | Kind |
|---|---|---|---|
| PNG, JPEG, GIF, WebP | `image/png`, `image/jpeg`, `image/gif`, `image/webp` | png; jpg, jpeg; gif; webp | image |
| PDF: `%PDF-` at 0, nothing but whitespace after the last `%%EOF` | `application/pdf` | pdf | document |
| OOXML: a zip with `[Content_Types].xml` naming exactly one Word, Excel or PowerPoint main part | the three OOXML types | docx, xlsx, pptx | document |
| UTF-8 text without NUL bytes | `text/plain` (txt, log, eml), `text/csv`, `application/json` | txt, log, csv, json, eml | document |

Refused, with a reason from `RefusalReason`: executables (PE, ELF, Mach-O, WebAssembly, DEX),
archives (zip, 7z, RAR, gzip, bzip2, xz, zstd, cab, tar), markup (text starting with `<` or
holding `<svg`, `<html`, `<?xml`, `<script` in its first KiB), scripts (`#!`, `%!`), RTF,
legacy Office (OLE compound files), macro-enabled or active OOXML (`vbaProject.bin`,
`vbaData.xml`, macro sheets, ActiveX, a `macroEnabled` content type), templates, a zip with a
comment, bytes before its first entry or after its end record, a PDF with trailing data,
text with NUL bytes or not UTF-8, empty files and files over 10 MiB.

OOXML is read from memory: at most 5000 entries, names up to 512 bytes, no duplicates, and
only `[Content_Types].xml` is decompressed (at most 1 MiB). Nothing is written to disk.

## Images are re-encoded (A4)

`reencode_image(data)` checks the header for 40 megapixels before any pixel is decoded
(`Image.MAX_IMAGE_PIXELS` is set to the same limit), applies the EXIF orientation to the
pixels, takes the first frame and writes a fresh image with no metadata: no EXIF or GPS, no
comments, no ICC profile, no text chunks, nothing appended. PNG and GIF become PNG, JPEG stays
JPEG (quality 90), WebP becomes PNG with transparency and JPEG without. The SHA-256 is of the
output bytes, which are what is stored.

## Scanning (A5)

| Setting | Values | Default |
|---|---|---|
| `VIBESOAR_ATTACHMENT_SCANNER` | `none`, `mock`, `clamd` | `none` (documents refused: deny by default) |
| `VIBESOAR_ATTACHMENT_CLAMD_ADDRESS` | `unix:///path` or `tcp://host:port` | `unix:///run/clamav/clamd.sock` |
| `VIBESOAR_ATTACHMENT_CLAMD_TIMEOUT_SECONDS` | 1 to 300 | 30 |
| `VIBESOAR_ATTACHMENT_CLAMD_MAX_BYTES` | 10 MiB to 100 MiB | 25 MiB (clamd's `StreamMaxLength` default) |

`load_settings()` refuses an invalid value at start and names the variable, never the value.

- `ClamdScanner` sends `zINSTREAM`, 64 KiB chunks each with a 4-byte big-endian length, and a
  zero-length chunk, then reads the NUL-terminated reply (at most 4 KiB). `stream: OK` is
  clean, `stream: <signature> FOUND` infected, anything ending in `ERROR` a scanner error.
  clamd speaks no TLS: use the Unix socket, or TCP on a local or pod network only (NFR-09).
- `MockScanner` flags the EICAR test string anywhere in the data
  (`Eicar-Test-Signature`). `MockScanner(failures=n)` fails the first n scans, for retry
  tests.
- A scan never raises for a scanner problem: a timeout, an unreachable socket, a reply that
  is too long, cut off or not understood, or data over the cap is `failed` with a
  `ScanFailure` code. Signature names are stored as bounded tokens
  (`[A-Za-z0-9._:/+-]`, at most 200), anything else becomes `unknown-signature`.

## Removal and legal holds (AN-024)

KNOTS has no path that removes an attachment: `app_rw` cannot delete `comment_attachments`
(migration 0026), and the files of a comment go only with their comment or work item, which
nothing deletes. `ensure_removable(attachment_id, ticket_id, held)` is the check a future
removal path calls first: it raises `AttachmentHeldError` (code `legal_hold`) when a legal hold
holds the attachment or its work item. `held` is the caller's lookup of `legal_hold_active`
(for example `vibesoar_layers.retention.held` bound to its session), so the package stays free
of the database. The database's delete guard (migration 0053) refuses a held attachment for
every login, the owner's cascades included.

## Logs

Log lines (`vibesoar.attachments`: `attachment.refused`, `attachment.image_reencoded`,
`attachment.scanned`) carry codes, reasons, media types, sizes, hashes, outcomes and
signature names, never a file name or content; `str()` of a refusal is
`<code>: <reason>`. Pillow's own debug lines print decoded metadata, so the `PIL` logger is
held at `WARNING`. `tests/test_logs.py` captures structlog and stdlib logs at debug level to
prove it.

## Tests

Every sample is generated in code (`tests/attachment_samples.py`): images with EXIF and GPS,
minimal PDF, OOXML and zips built in memory, PE and ELF headers. The EICAR string is assembled
from pieces, so no file in the repository is an EICAR file. `ClamdScanner` is tested against
a fake clamd server on a Unix socket and on TCP. `tests/test_removal.py`: the removal check.
