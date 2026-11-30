# ADR 0023: Screenshots and files in comments, pasted with Ctrl V

- Status: accepted (2026-11-06, the user: "make the comments accept screenshot and files with CTRL V")
- Builds on: the activity feed (VS-0xx), NFR-06, NFR-07, NFR-11, ADR 0020 (the window kit)

## Context

Analysts paste screenshots of consoles and attach reports, mails and logs to a case all day. KNOTS comments take markdown text only, so this evidence lives in chat tools and mailboxes, outside the audit trail and outside the work item's classification.

A file upload is also the easiest way into a bank's network: malware, active content (SVG, HTML), polyglot files, and metadata such as GPS positions in photos. The design must keep every comment rule (one audit record and one activity entry, classification, masking, sanitised markdown) and add none of these risks.

## Decision

### A1 Paste, drop or attach

- **Composers:** the comment composer on the work item and the reply composer of the staff portal accept:
  - **Ctrl V / ⌘ V** of a screenshot or of files copied in the file manager;
  - drag and drop;
  - an **Attach files** button, for the keyboard and for screen readers.
- **Before sending,** each file shows as a chip with name, size and a remove button. An image also gets a thumbnail.
- **Inline placement:** a pasted image inserts `![Screenshot 14:32](attachment:screenshot-2026-11-06-1432.png)` at the cursor, so the author decides where it sits in the text.
- **Feedback:** a refused file says why and what to do instead, before anything is sent.

### A2 One comment, one request

- The files travel with the comment in `POST /tickets/{ticketId}/comments`, as `attachments` of `CommentCreate`: name, media type and base64 content, validated by Pydantic.
- So a comment with files is still **one mutation, one audit record and one activity entry**. There are no orphaned uploads to collect.
- **Limits:**
  - per file: 10 MiB;
  - per comment: 5 files and 20 MiB;
  - name ≤ 120 characters, without path separators or control characters.
- **Proxy:** nginx raises its body limit to 32 MiB for this route only.
- **Edits:** editing a comment within its 15 minutes changes the text only. Attachments cannot be added, replaced or removed.

### A3 Allowed by content, not by name

The server sniffs the bytes. The file name and the browser's media type are only hints, and a mismatch is refused.

| Kind | Types | Shown as |
| --- | --- | --- |
| image | PNG, JPEG, GIF, WebP | thumbnail and inline image |
| document | PDF; plain text (`.txt`, `.log`, `.csv`, `.json`, `.eml` as text); Word, Excel and PowerPoint without macros (OOXML with no `vbaProject.bin`) | file chip, download only |

Everything else is refused (`attachment_type_refused`):

- executables, scripts, archives;
- SVG, HTML, XML;
- macro-enabled Office files and legacy Office formats;
- anything unrecognised.

The refusal says: "Comments keep screenshots and documents. Send a suspicious file to the sandbox from the work item instead."

### A4 Images are re-encoded

- Every image is decoded and written again by the server: PNG stays PNG, the rest becomes PNG or JPEG.
- This drops EXIF and GPS data, comments, colour-profile tricks and appended payloads.
- A decompression-bomb limit of 40 megapixels applies. Animated GIFs keep only their first frame.
- The original bytes are not kept. The SHA-256 of what is stored is shown.

### A5 Documents are scanned before anyone can open them

- A document is stored as `scanning`, and the worker scans it through the `AttachmentScanner` interface:
  - **`clamd`:** ClamAV's daemon over its socket protocol. It runs as a separate service, and its signatures come from the bank's mirror, so it works air-gapped;
  - **`mock`:** for the demo and the tests. It flags the EICAR test string.
- **Outcomes:**
  - `clean`: the document can be downloaded;
  - `infected`: it is never served, only its hash, size and the scanner's signature name are shown, and a system note is written;
  - `failed`: the scan is retried, then held for a platform admin.
- **No scanner configured:** documents are refused (`attachment_scanner_missing`) and only images are accepted. Deny by default.

### A6 Stored in PostgreSQL, under the comment's rules

- **Table `comment_attachments`:** id, ticket id, activity entry id, file name, media type, kind, size, SHA-256, width and height for images, scan status, scanner signature, content (`bytea`), created by and created at.
  - It is insert-only, apart from the scan status, which only the worker sets.
- **Storage:** no new storage service, so backups and encryption at rest are those of the database (NFR-09). Retention follows the work item.
- **Access:**
  - row-level security as for the activity entry: the work item's classification and the comment's visibility. A comment with `requester` visibility shares its files with the requester;
  - who cannot read the comment cannot read or list its files;
  - on a CID work item without need to know, the masked comment hides its files as well (NFR-07).

### A7 Served so that a browser cannot run it

- `GET /tickets/{ticketId}/attachments/{attachmentId}` serves the stored bytes, with these headers:
  - `Content-Type` from the sniffed type and `X-Content-Type-Options: nosniff`;
  - `Content-Security-Policy: sandbox; default-src 'none'`;
  - `Cross-Origin-Resource-Policy: same-origin`;
  - `Cache-Control: private, no-store`.
- Images are served `inline`. Documents are served as `attachment` and only when `clean`.
- **Audit:** every download on a confidential or CID work item writes an audit read record (NFR-06).
- **Logs, notifications and audit details** carry ids, kind, size, hash and scan status, never a file name or content. A notification says "with 2 attachments".

### A8 Markdown

- The comment's text is stored as written, with `attachment:<name>`. The server resolves the reference to the attachment's URL when it renders the comment, and only to that comment's own files; it never stores the resolved URL. On create (and on an edit), a reference to a name that is not attached to the comment is still refused (`attachment_reference_unknown`).
- **Server sanitizer (nh3):** allows `<img>` with `src` and `alt` only, and only when `src` is `/api/v1/tickets/<the same ticket>/attachments/<id>`.
- **Web (DOMPurify):** the same rule on the client.
- Every other image source stays text, as today.

## Consequences

- Evidence lands where it belongs: in the work item, classified, audited, and in the export.
- **New dependencies:**
  - Pillow, licence MIT-CMU (HPND, permissive), added as a named exception;
  - a ClamAV service in production deployments.
- **The database grows.** For example, 20 screenshots a day at 300 KiB come to about 2 GiB a year. The runbook gets a sizing line.
- **Base64 adds a third** to the request size; the limits account for it.
- **The demo** runs with the mock scanner, so the EICAR string shows the infected path.

## Alternatives

- **An upload route that returns pending ids**, then the comment: better for very large files, but each upload is a mutation without an activity entry, and orphans need collecting. Rejected for comments; reconsider for evidence packages.
- **Object storage (MinIO or S3):** better for gigabytes, but a new service, a new credential and a second backup. Not needed at these sizes.
- **Scanning in the sandbox capability (ANY.RUN):** a detonation service, often SaaS. Sending every comment document there would breach data residency (NFR-02). The sandbox stays for suspicious samples on purpose.
