# Attachments backlog: screenshots and files in comments

Design: [ADR 0023](../../adr/0023-attachments-in-comments.md). The user asked on 2026-11-06: "make the comments accept screenshot and files with CTRL V". `CLAUDE.md`, the NFRs and the earlier decisions still apply. The run follows `scripts/orchestration/AGENT_BRIEF.md`, shares its at most 4 agents with the notebooks run (`NOTEBOOKS_BACKLOG.md`), and merges one at a time with `mergeseq.sh`. Progress is tracked in `NOTEBOOKS_PROGRESS.md` under "Attachments".

## 0. Order

| Wave | Issues | Why |
| --- | --- | --- |
| A0 | AT-002 | pure package; needs nothing, starts at once |
| A1 | AT-001 | contracts and migration; after NB-001 is merged (both regenerate `openapi.json`), before NB-002 (both edit `models.py` and take a migration number) |
| A2 | AT-003, AT-004, AT-005 | API, worker, web; in parallel, after AT-001 and AT-002 |
| A3 | AT-006 | e2e, docs, threat model, homelab; after A2 |

The migration takes the next free number when AT-001 starts. Nothing in this backlog changes the golden wire log.

## 1. Issues

Every issue: its acceptance criteria plus the global definition of done (`CLAUDE.md`). Logs, reports and audit details carry ids, kind, size, hash and scan status, never a file name or content.

### AT-001 Contracts and migration

- **Owns:**
  - `packages/contracts/` and `packages/contracts-ts/` (regenerate);
  - `apps/api/tests/test_contract_routes.py` (`PENDING_ROUTES`);
  - one new migration `packages/db/src/vibesoar_db/migrations/versions/00NN_comment_attachments.py`;
  - `packages/db/src/vibesoar_db/models.py`.
- **Tasks:**
  - Contracts in `vibesoar_contracts.activity`:
    - `AttachmentUpload`: `fileName`, `mediaType`, `contentBase64`, with the limits of ADR 0023 A2 as validators;
    - `CommentCreate.attachments` (default empty, at most 5, at most 20 MiB decoded);
    - `AttachmentKind` (`image`, `document`) and `AttachmentScanStatus` (`not_needed`, `scanning`, `clean`, `infected`, `failed`);
    - `CommentAttachment`: id, ticket id, entry id, file name, media type, kind, size, SHA-256, width, height, scan status, scanner signature, created by, created at;
    - `ActivityEntry.attachments` (read only, default empty);
    - the refusal codes `attachment_type_refused`, `attachment_too_large`, `attachment_reference_unknown`, `attachment_scanner_missing`, `attachment_not_available`.
  - Route `GET /tickets/{ticketId}/attachments/{attachmentId}` (`getAttachment`), in `PENDING_ROUTES`.
  - The migration, following the RLS pattern of the activity tables:
    - `comment_attachments` as in ADR 0023 A6;
    - forced RLS by the ticket's classification and the entry's visibility;
    - insert-only for `app_rw`, except `scan_status` and `scanner_signature`, which only the worker role may update.
- **Acceptance criteria:**
  - [ ] `openapi.json` and the generated client are current; valid and invalid fixture tests exist for every new schema, including an oversized file, a sixth file, and a name with `/`, `\`, `..` or a control character
  - [ ] Migration up and down on a scratch database. Tests show that `app_rw` cannot update content, hash, name or kind, and cannot delete. They also show that a reader without the ticket's classification sees no row
  - [ ] Existing comment requests without `attachments` validate unchanged; the full `make check` passes

### AT-002 The attachments package (wave A0, starts at once)

- **Owns:**
  - `packages/attachments/` (new workspace package `vibesoar_attachments` with its tests);
  - its entry in the root `pyproject.toml` workspace members;
  - `uv.lock`;
  - the `pillow` exception in `licenses-allowlist.toml` (MIT-CMU, with its reason).
- **Tasks:**
  - **`sniff(data, file_name, declared_type)`:** returns the kind and the real media type, or a refusal. It works from magic bytes and follows ADR 0023 A3 exactly:
    - OOXML is checked as a zip for `[Content_Types].xml` and for the absence of `vbaProject.bin`, with no extraction to disk;
    - text must be valid UTF-8 without NUL bytes;
    - a mismatch between the sniffed type, the name and the declared type is refused.
  - **`reencode_image(data)`:** decodes with Pillow and writes again, with these limits:
    - `Image.MAX_IMAGE_PIXELS` set to 40 MP, and a bomb raises a refusal;
    - only the first frame of a GIF is kept;
    - no metadata is written;
    - it returns the bytes, media type, width, height and SHA-256.
  - **`AttachmentScanner`:** a protocol with an async `scan(data) -> ScanResult` (clean, infected with a signature name, or failed), and two adapters:
    - `ClamdScanner`: the clamd `INSTREAM` protocol over a Unix or TCP socket, with chunking, a size cap and a timeout;
    - `MockScanner`: flags the EICAR test string.

    The scanner is chosen from settings: `VIBESOAR_ATTACHMENT_SCANNER=none|mock|clamd`, with its address.
- **Acceptance criteria:**
  - [ ] Tests for every allowed type and for every refused class: PE and ELF executables, a shell script, ZIP, 7z, SVG, HTML, XML, `docm` and an OOXML file holding `vbaProject.bin`, legacy `.doc`, a PNG renamed to `.pdf`, a PDF with a JPEG header appended, text with NUL bytes, and an empty file
  - [ ] Re-encoding removes EXIF and GPS data (a test image carries both), refuses a bomb, and keeps the size of an ordinary screenshot within 2× of the input
  - [ ] `ClamdScanner` is tested against a fake clamd socket server: clean, `FOUND`, an error and a timeout. `MockScanner` flags EICAR
  - [ ] No file content or name in any log line (a test captures the logs)

### AT-003 The API: comments with attachments, the download route, markdown (wave A2)

- **Owns:**
  - `apps/api/src/vibesoar_api/activity/`;
  - `packages/markdown/`;
  - `infra/docker/nginx.conf` (the body limit for the comments route only);
  - `apps/api/pyproject.toml`, to depend on `vibesoar-attachments`.
- **Tasks:**
  - **`create_comment`** stores the attachments in the same transaction as the comment, still one audit record and one activity entry:
    - images are re-encoded;
    - documents are stored as `scanning`, and a scan task is queued (AT-004);
    - with `VIBESOAR_ATTACHMENT_SCANNER=none`, documents are refused with `attachment_scanner_missing`.

    The audit details hold ids, kinds, sizes, hashes and the count.
  - **`attachment:<name>`** references are resolved to the download URL. Unknown names are refused with `attachment_reference_unknown`.
  - **`GET …/attachments/{id}`:** the headers of ADR 0023 A7, and the same read permission as the comment, so an unreadable comment answers 404, not 403.
    - A document that is not `clean` answers 409 `attachment_not_available`.
    - A download on a confidential or CID ticket writes one audit read record.
  - **The markdown sanitizer** allows `<img src alt>` only for this ticket's attachment URLs; a test proves that every other `src` stays text.
  - **Rate limit:** the existing comment limiter counts a comment with files as one, and adds a byte budget per user and hour (200 MiB).
- **Acceptance criteria:**
  - [ ] API tests:
    - a comment with an image and a PDF writes one audit record and one activity entry;
    - the image comes back re-encoded without EXIF, and the PDF as `scanning`;
    - requester visibility shares the files with the requester and nobody else;
    - an auditor reads but cannot comment;
    - CID without need to know hides the files;
    - the response headers are exact.
  - [ ] XSS tests: an `<img onerror>`, a `javascript:` URL, an attachment URL of another ticket and a protocol-relative URL all stay text
  - [ ] No file name or content in the logs or in notifications (tests)

### AT-004 The worker: scan documents (wave A2)

- **Owns:** `apps/worker/src/vibesoar_worker/attachments/` (new, tests in `apps/worker/tests/attachments/`, a folder name not used by another app).
- **Tasks:**
  - **A Procrastinate task `scan_attachment(attachment_id)`:** reads the content, scans it with the configured scanner, then sets `clean`, `infected` (with the signature) or `failed`. It uses the idempotency key `scan:<attachment id>:<sha256>`.
  - **On `infected`:** one system note on the work item ("A file attached to a comment was flagged by the virus scanner (signature …) and is blocked") and one audit record.
  - **On `failed`:** up to 3 retries with backoff, then `failed` stays and a platform admin sees it in the health page's counts.
- **Acceptance criteria:**
  - [ ] Tests with `MockScanner`: clean, EICAR flagged with its system note, the retries and the final `failed`, and idempotency: a second run changes nothing
  - [ ] A scanner outage fails no other task (NFR-12)

### AT-005 The web: paste, drop, attach, show (wave A2)

- **Owns:**
  - `apps/web/src/activity/`;
  - `apps/web/src/portal/MyRequestPage.tsx` (the reply composer only);
  - the activity and portal message catalogs.
- **Tasks:**
  - **`MarkdownComposer`** handles:
    - the `paste` event (`clipboardData.files`, image items), drag and drop, and an `Attach files` button with a hidden file input;
    - the same type and size checks as the server, before sending, with the refusal text of ADR 0023 A3;
    - for a pasted image, an `![Screenshot HH:MM](attachment:screenshot-YYYY-MM-DD-HHMM.png)` reference at the cursor (a second paste in the same minute gets a suffix);
    - chips with name, size, a thumbnail from a `blob:` URL (revoked on remove and on send), and a remove button;
    - base64 encoding on send, with progress while sending.
  - **`ActivityFeed`** shows a comment's attachments:
    - images as thumbnails that open full size;
    - documents as chips with size, hash (short, with copy) and status: "Scanning…", "Download", or "Blocked: flagged by the virus scanner".
  - **DOMPurify** allows `<img>` only for this ticket's attachment URLs, the same rule as the server.
  - **Accessibility:** the button and the chips are keyboard reachable, a live region announces "2 files attached" and refusals, and an image without alt text gets its file name.
- **Acceptance criteria:**
  - [ ] Vitest:
    - pasting an image and a file adds both chips and the image reference;
    - a refused type shows the reason and is not sent;
    - remove revokes the `blob:` URL;
    - the request body matches the contract (zod);
    - the feed renders the three document states.
  - [ ] XSS tests in `xss.test.tsx` for the attachment cases of AT-003
  - [ ] Light and dark, 1440 and 390 screenshots of the composer with two chips and a comment with a screenshot and a PDF, in `var/screens/AT-005/`

### AT-006 End to end, docs, threat model, homelab (wave A3)

- **Owns:**
  - `e2e/`;
  - `docs/threat-model.md` (a new row group for attachments);
  - `docs/runbook.md` (sizing and the ClamAV service);
  - `infra/docker-compose.yml` and `scripts/homelab/`, for `VIBESOAR_ATTACHMENT_SCANNER=mock` in the demo and the homelab;
  - the module READMEs.
- **Tasks:**
  - **A spec `17-attachments`:**
    - R. Keller pastes a screenshot (a generated PNG with EXIF) into a comment on SEC-INC-48213, and attaches a PDF and the EICAR file;
    - the screenshot shows inline, the PDF becomes downloadable after the scan, and EICAR is blocked with its system note;
    - auditor1 sees the files but has no composer;
    - Jana Meier sees only the files of a requester reply on her own request;
    - a downloaded image has no EXIF.
  - **The runbook** gets the ClamAV service, air-gapped signature updates and the database sizing.
  - **The threat model** covers malicious files, polyglots, active content, metadata leaks, the scanner as a dependency, and storage exhaustion.
- **Acceptance criteria:**
  - [ ] On an isolated stack: the full e2e suite, `demo-play` with 0 failed, and `demo-showcase` pass
  - [ ] The homelab smoke still passes; the body limit of the homelab proxy is documented if it is lower than 32 MiB
