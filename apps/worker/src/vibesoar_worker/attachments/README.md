# Document scans (`vibesoar_worker.attachments`, AT-004)

The worker side of [ADR 0023](../../../../../docs/adr/0023-attachments-in-comments.md) A5: a document attached to a comment is stored as `scanning`, and this task decides whether anyone may download it.

| Task | Queue | Payload | Queueing lock |
|---|---|---|---|
| `vibesoar.attachments.scan_attachment` (alias `scan_attachment`) | `attachments` | `{"attachment_id": "<uuid>"}` | `scan:<attachment id>:<sha256>` |

The API defers the job in the comment's transaction, the same way `kernel/queue.py` defers action runs (`procrastinate_defer_jobs_v1` with the lock, absorbing the unique violation of a job that already waits). From Python: `await defer_scan(attachment_id, sha256)`.

## One scan (`scan.py`)

1. Read the row. Only now is the deferred `content` column loaded. If the row is gone (its comment or work item was deleted), is an image (`not_needed`), or is already `clean` or `infected`, the job does nothing (`skipped`). A second run changes nothing and does not scan again.
2. Scan the bytes with the scanner configured by `VIBESOAR_ATTACHMENT_SCANNER` (`vibesoar_attachments.build_scanner`).
3. Write the outcome under a row lock, in one transaction with its outbox event. The sessions are system scoped (`vibesoar_db.rls.system_sessions`). Only system scope may move `scan_status` (policy `comment_attachments_scan`, trigger `comment_attachments_guard`).

| Outcome | Status | Event | Activity | Audit |
|---|---|---|---|---|
| clean | `clean` | `comment_attachment.clean` | none | one record |
| infected | `infected` + signature | `comment_attachment.infected` | one system note on the work item | one record |
| failed, last attempt | `failed` (held) | `comment_attachment.scan_failed` | none | one record |
| failed, earlier attempt | stays `scanning` | none (the job is retried) | none | none |

The note reads: "KNOTS noted that a file attached to a comment was flagged by the virus scanner (signature Eicar-Test-Signature) and is blocked". Its text comes from `verb` and `object` in the payload, as every worker note does. Notes are not localised on the server.

Events carry these fields:

- ids: the attachment, its comment, and the work item. The work item is `ticketId` only for `infected`, so only that event gets a note; the other two carry it as `workItemId`;
- the file: kind, media type, size and SHA-256;
- the scan: the scanner id, the signature name, the failure code and `idempotencyKey`.

They never carry the file name or the content. Log events (`attachment.scan_step`, `attachment.scanner_crashed`, `attachment.scanner_settings_invalid`, plus the package's `attachment.scanned`) carry the same kinds of values.

## Retries and outages (NFR-12)

- **Retries:** at most 3, with exponential backoff of 5, 25 and 125 s (`tasks.RETRY_STRATEGY`). The last attempt holds the document as `failed`. A failure that no retry can fix is held at once: `too_large`, a document above `VIBESOAR_ATTACHMENT_CLAMD_MAX_BYTES`.
- **No scanner configured**, or invalid scanner settings, in the worker: the job fails with `scanner_missing` and is retried, then the document is held. It is never served.
- **Breaker:** after an outage (connection, timeout, or an adapter that raised), the scanner is not called for 30 s. Jobs in that window fail fast (`scanner_unavailable`) and keep their backoff. An outage therefore costs the worker at most one scanner timeout per window, and every other task keeps running.
- **A held document can be scanned again:** defer the job once more, because `failed -> clean | infected` is allowed. A held document that fails again writes no second record.

## Metrics

`vibesoar_attachment_scans_total{scanner, outcome}` (`clean`, `infected`, `retry`, `failed`, `skipped`) on the worker's `/metrics`. An alert on `increase(vibesoar_attachment_scans_total{outcome="failed"}[1h]) > 0` finds held documents.

Tests: `apps/worker/tests/attachments/`.
