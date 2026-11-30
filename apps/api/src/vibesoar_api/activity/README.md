# Activity feed and comments (VS-014, KN-011)

GitLab-style feed per ticket: markdown comments plus one system note per domain event.

## Routes

| Operation | Route | Notes |
|---|---|---|
| `listActivity` | `GET /api/v1/tickets/{ticketId}/activity?filter=all\|comments\|history&cursor&limit` | Chronological, cursor pagination, entries above the reader's classification are hidden. A page with CID entries emits `activity.read` and commits before answering |
| `createComment` | `POST /api/v1/tickets/{ticketId}/comments` | Raw markdown, max 20 000 characters, 30 per user and minute. Emits `comment.created` |
| `updateComment` | `PATCH /api/v1/tickets/{ticketId}/comments/{entryId}` | Author only, within 15 minutes, else `409 conflict`. Keeps the previous text in `activity_entry_versions`, bumps `version`. Emits `comment.edited` |
| `getAttachment` | `GET /api/v1/tickets/{ticketId}/attachments/{attachmentId}` | A comment's file (ADR 0023), see [Attachments](#attachments-adr-0023) |
| `previewMarkdown` | `POST /api/v1/markdown/preview` | 120 per user and minute |

Every returned entry carries `html`: `vibesoar_markdown.render()` with the reader's
reference visibility, identical to the preview of the same text for the same reader. At
most 100 distinct references per document are resolved; further ones stay plain text.
Rate limits are in memory per process (`ratelimit.py`, installed by `setup(app)`) and
answer `429 rate_limited` (documented in the contract for `createComment` and `previewMarkdown`).

A ticket that does not exist and a ticket the caller may not read both answer `404`.

## Authorization

`policy.py` holds `ActivityPolicy` and the injectable dependency `get_activity_policy`.
The default uses **the tickets module's decision**: the ticket is loaded with
`vibesoar_api.tickets.service.load` (data owner, provenance links) under the caller's row
level security, and the feed, comments, edits and previews need `can(ticket.read)`; a
ticket the caller may not read answers `404`, exactly like `getTicket` (it used to check the
classification only, so any cleared caller could read any feed). Commenting and editing
need `can(ticket.comment)`: `auditor`, masked CID readers and read grants never write.
Entries above the caller's clearance are returned only on a ticket read by grant or as a
masked CID read, and then masked (`textMd` and `html` are `[CID masked]`, `entityRef` and
`eventRef` null) unless `cid.reveal` is allowed. Such an entry names what it masks in
`maskedFields` (AN-083): `textMd`, in a `cid` context `entityRef` and `eventRef`, and a
comment's `attachments`, each whatever the entry held, so the list never tells whether a
masked entry had any; a requester's neutral state note and a cleared reader get `[]`
(`tests/activity/test_activity_masked_fields.py`). The web shows the placeholder from it.
**Times (AN-105, `times.py`):** where the ticket's `updatedAt` or `closedAt` is masked for
the reader (`vibesoar_policy.masks_dates` on `ticket_fields_to_mask`, no `cid.reveal`),
every entry withholds `createdAt`, `editedAt` and its files' `createdAt` (`null`, named in
`maskedFields`, through `mask_fields`), whatever its text: a system note's time is the masked
date, every other time bounds it by its place in the feed. The order stays; so do the page
boundaries and `total`. The page cursor for that reader names the last entry only, never a
time, and is found again under the page's own conditions (visibility, ceiling, filter); a
time cursor from that reader, or an entry they do not see, answers `422` exactly like a
malformed cursor, so a crafted time never sorts the entries around it. A cleared reader's
answers and cursors are as before. `createComment` and `updateComment` answer the author the
same way (`tests/activity/test_activity_masked_times.py`). References link only to tickets the reader
may read (same decision) and to existing firewall rules.

**Insider risk cases (ADR 0029 IR4, IR10; AN-023):**

- **The reference renderer never links a case**, for any reader, its own readers included
  (`DefaultActivityPolicy.visible_references` leaves `insider_case` out): a case id in a
  comment or a preview stays the text its author wrote. Showing the stub's fixed title
  instead would tell every reader that the id names an existing case (an oracle); the
  stricter choice adds nothing. The generic ticket page answers 404 for a case anyway.
- **No mention notifies about a case** (`mention_recipients` answers nobody for one; the
  case's comments take no mentions, AN-022).
- **The trigger's note** (`insider_note.py`): the feed of a case's trigger incident shows
  "Linked to an insider risk case." (no case id, subject, pseudonym, actor or link) to the
  case's readers only (level `case` or `identity`), in the full view, and nothing to
  anyone else, not even a count. It is derived on each read from
  `insider_cases.trigger_ticket_id`, never stored on the trigger, so no export, audit
  record or later policy change can expose it; the case's `insider.case_opened` stays the
  one audit record and activity entry of the opening. Its id is a UUIDv5 of the case id,
  its time the case's creation, so order and cursor hold; `filter=comments` leaves it out.

## Requester view (ADR 0012, KN-011)

A caller who reads the ticket only through `employee` (`ActivityPolicy.view` is
`requester`, from `vibesoar_policy.ticket_view`) gets the requester view of the feed:

- only entries with `visibility = requester` and the system notes of state changes
  (`ticket.transitioned`, or `ticket.decided` that approved or rejected it: `fromState`
  and `toState` differ). Internal comments and every other note never appear, also not in
  `total`. The filter runs in SQL (`visible_in`), next to the classification ceiling;
- `entityRef`, `eventRef` and `via` are null on every entry, and `actorId` is null unless
  one of the people who raised the item wrote it (requester, creator, the person it is
  for): staff stay anonymous, the web app shows such entries as "Security team" (L2).
  State change notes read "The state changed from new to triage", without the analyst's
  name;
- every comment they write is stored with `visibility = requester`, whatever the body says
  (`comment_visibility`), and notifies nobody: a mention makes a person involved, and a
  requester must not be able to pull staff onto their item;
- editing an internal entry answers 404;
- **client data is refused on the requester side** (KN-033, finding KT-F3): every comment
  stored with visibility `requester`, created or edited, by the requester or by staff
  replying to them, goes through the staff portal's free-text check
  (`vibesoar_api.portal.text.free_text`): text that looks like client data (IBAN, card or
  AHV number) answers `422` with `details` `{"field": "textMd", "reason":
  "possible_client_data"}`, empty or overlong text (more than 60 lines) `422` as well.
  A requester's own text is stored as the portal stores free text (cleaned, links
  defanged, so nothing they write is clickable for staff); staff text is kept as written.
  Internal notes are not checked.

Staff choose the visibility per comment (`CommentCreate.visibility`, default `internal`),
so writing to the requester is always a deliberate choice. A `requester` comment is read by
**everyone who reads the item in the requester view**: the requester, the person it is
for, routed approvers (line manager, service owner) and any of them who watch it. Write it
for all of them (security review L3). Entries carry their
`visibility`, and `comment.created` events carry it too.

## Attachments (ADR 0023)

Screenshots and documents travel with the comment in `CommentCreate.attachments`
(`attachments.py`): one request, **one `comment.created` event (the audit record) and the
comment as the one activity entry**. A comment's files never change afterwards; an edit
changes the text only.

**Accept.** Each file is sniffed by its bytes (`vibesoar_attachments.sniff`; name and
declared type are hints, a mismatch is refused), then:

- an image is re-encoded off the event loop (`asyncio.to_thread`, ADR 0023 A4: no EXIF,
  GPS or appended bytes; PNG or JPEG) and stored `not_needed`;
- a document is stored `scanning`, and a Procrastinate job is inserted **in the same
  transaction**: task `vibesoar.attachments.scan_attachment` (AT-004), queue
  `attachments`, argument `attachment_id` (UUID string), queueing lock
  `scan:<attachment id>:<sha256>`;
- without a scanner (`VIBESOAR_ATTACHMENT_SCANNER=none`, the default) documents are
  refused and images accepted. The settings are read when the app is built
  (`attachments.install`), so a value outside its bounds stops the start. The demo compose
  file and the homelab set `mock` on the API and the worker (`infra/docker-compose.yml`);
  production uses `clamd` (`docs/runbook.md` section 17).

The first refused file refuses the whole comment, nothing is stored. Refusals answer
`422 validation_failed` with `details`:

| `details` | When |
|---|---|
| `{"field": "attachments", "index": n, "reason": "attachment_type_refused"}` | not an allowed image or document by its bytes, or name or declared type disagree |
| `{"field": "attachments", "index": n, "reason": "attachment_too_large"}` | over 40 megapixels, or over 20 MiB after re-encoding (the contract refuses files over 10 MiB, more than 5 files and more than 20 MiB together as plain `validation_failed`) |
| `{"field": "attachments", "index": n, "reason": "attachment_scanner_missing"}` | a document while no scanner is configured |
| `{"field": "textMd", "reason": "attachment_reference_unknown"}` | the text places `attachment:<name>` (image or link) that is not one of the comment's files; also on an edit |

**Markdown.** The stored text keeps `![Screenshot 14:32](attachment:<name>)` as written;
`html` resolves it to `<img src="/api/v1/tickets/<ticket>/attachments/<id>" alt="...">`
for that comment's own files only (`vibesoar_markdown.AttachmentLinks`). Raw attachment
URLs, other tickets' URLs and every other image source stay text. A link
`[x](attachment:<name>)` keeps its text only. The preview has no files, so there the
reference stays text.

**Feed.** `ActivityEntry.attachments` lists the files in upload order (`created_at` is the
comment's time plus one microsecond per position), without content. A masked comment (CID
without need to know) has `attachments: []`. In the requester view only `requester`
comments appear, and a staff member's file shows `createdBy` `vibesoar` (KNOTS), so staff
stay anonymous (L2).

**Download** (`service.read_attachment`), the same read decision as the comment:

- `404` when the ticket is not readable, the comment is above the caller's ceiling, not
  in their view (requester view: internal comments), masked, or the id is unknown;
- `409 conflict` with `details` `{"reason": "attachment_not_available", "scanStatus": ...}`
  for a document that is not `clean`;
- headers (ADR 0023 A7): `Content-Type` from the sniffed type (`; charset=utf-8` for
  text), `Content-Disposition` `inline` (image) or `attachment` (document) with an ASCII
  `filename` and an RFC 5987 `filename*`, `X-Content-Type-Options: nosniff`,
  `Content-Security-Policy: sandbox; default-src 'none'`,
  `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: private, no-store`. The
  API-wide `SecurityHeadersMiddleware` currently replaces the CSP with the API policy
  (no `sandbox`) and sets `Cache-Control: no-store` on credentialed requests; a contract
  change for `vibesoar_api.security.headers` is pending (strict `xfail`
  `test_the_download_csp_sandboxes_the_file`);
- a download on a confidential or CID ticket (or of a CID comment) writes one
  `attachment.read` event (`ticketId`, `entryId`, `attachmentId`, `kind`, `sizeBytes`,
  `sha256`, `scanStatus`), with `activity_processed_at` set (audit writer only, no note),
  committed before the bytes leave.

**Limits.** The comment limiter counts a comment with files as one comment; its files'
decoded bytes also count against 200 MiB per user and hour (`RateLimiter.charge_bytes`,
`429 rate_limited` with `retryAfterSeconds`). nginx allows 32 MiB for
`POST /api/v1/tickets/<id>/comments` only (`infra/docker/nginx.conf`), 1 MiB elsewhere.

**Nothing names a file.** Log lines (`activity.attachment_stored`: ticket, entry and
attachment id, kind, size, SHA-256, scan status; the package's `attachment.refused` and
`attachment.image_reencoded`), event payloads and notifications never carry a file name
or content (`test_activity_attachments.py`). The `comment.created` payload adds
`attachments` (`id`, `kind`, `sizeBytes`, `sha256`, `scanStatus` per file) and
`attachmentCount`, only when the comment has files.

## Row level security

`rls.py` scopes each transaction with `SET LOCAL` semantics (`set_config(..., true)`)
through `vibesoar_api.authz.apply_row_security`, the same scope as every other module
(clearance, explicit grants, masked CID reads), so the database filters what the
application policy filters. Only the outbox
consumer uses the system scope (`max_classification = 'cid'`). Tests run the endpoints and
the consumer as `app_rw`, because RLS does not filter the owner.

## Mentions

`@login` links on syntax alone, so a preview never reveals whether a login exists.
Notifications (`notifications` row of kind `mention`, ticket id and actor only, never content,
NFR-07) go only to recipients from `ActivityPolicy.mention_recipients`. The default: active
users with a reading business role (analysts, incident responders, SOC leads, approvers,
auditors; never `employee`) **who can already read the ticket** in the full view (their
roles and teams from the directory cache, `internal` clearance, no grants), on internal
tickets only. A mention never grants access (security review L1): mentioning someone who
cannot read the ticket notifies nobody, the mention stays in the text only. The response
header `X-Mentions-Not-Notified` and the event field `mentionsNotNotified` give how many
mentioned people got no notification, as a count only. A notification puts the ticket in
the person's `involved` list while they can read it. Others are dropped silently. One comment causes at most 20
notifications over its life, and a login mentioned in any earlier version is not notified
again. Mentions in code are ignored.

A work item tagged `testing` (canaries, rehearsals, LIVE L9, `vibesoar_policy.testing.notifies`) notifies nobody: mentions there are counted in `X-Mentions-Not-Notified` only (`test_activity_testing.py`).

## Classification and audit

An entry with `containsCid` is classified `cid`, also when its ticket is not (system notes
and comments). Outbox payloads carry ids, versions and hashes, never comment text:

| Event | Payload |
|---|---|
| `comment.created` | `ticketId`, `entryId`, `version` (1), `visibility`, `textSha256`, `mentions`, `mentionsNotNotified`; with files also `attachments` and `attachmentCount` |
| `comment.edited` | `ticketId`, `entryId`, `version`, `previousVersion`, `previousVersionId` (row in `activity_entry_versions`), `previousTextSha256`, `textSha256`, `mentions`, `mentionsNotNotified` |
| `activity.read` | `ticketId`, `entryIds` (the CID entries returned), `count`. Inserted with `activity_processed_at` set, for the audit writer only |
| `attachment.read` | `ticketId`, `entryId`, `attachmentId`, `kind`, `sizeBytes`, `sha256`, `scanStatus`: a download on a confidential or CID ticket. Inserted like `activity.read` |

The earlier text lives in `activity_entry_versions` (append-only, same classification and
row level security as the entry).

## Outbox consumer

`consumer.process_pending(session)` claims unprocessed outbox rows (`FOR UPDATE SKIP LOCKED`),
writes one activity entry per event and sets `activity_processed_at`. Run it with
`python -m vibesoar_api.activity` (polls every second).

- `comment.*`: the comment already is the activity entry; its `eventRef` is set, no note.
- Events about a ticket (aggregate `ticket`, or `ticketId` in the payload) become a system
  note, for example "R. Keller ran Reset password and revoke sessions via Identity".
- Other events are only marked as processed.

Producers describe their event with these optional payload keys:

| Key | Use |
|---|---|
| `ticketId` | The ticket, when the aggregate is not the ticket |
| `verb`, `object` | The sentence: `ran` + `Reset password and revoke sessions` |
| `via`, `viaLabel` | Connector or module slug, and its label (default: slug in title case) |
| `entityRef` | The entity touched, for example `user:jmeier` |
| `containsCid` | `true` when the note text holds CID |

Without `verb`, known types get a template: `ticket.created`, `ticket.updated` (`fields`),
`ticket.transitioned` (`fromState`, `toState`), `ticket.assigned` (`assigneeId`),
`action.completed` (`actionTitle`). Any other type gets "<actor> recorded <type>". Producer
text is escaped, so it cannot add links or formatting. Notes inherit the ticket's
classification.

### Deadlocks, lost connections and lock order

**Why it deadlocked (operator run).** A note's insert into `activity_entries` takes
`FOR KEY SHARE` on its ticket and its actor through the foreign keys, and the consumer
kept those locks until its batch committed. Ticket mutations lock tickets `FOR UPDATE`
(`tickets.service.load(for_update=True)`), which conflicts with `FOR KEY SHARE`, and some
lock a second ticket or a user afterwards (reports, identity flows, the reconciler). A
batch that had noted ticket A and then waited for ticket B, while a mutation held B and
asked for A, was a cycle: PostgreSQL aborted the consumer with `40P01` and the process
exited. The foreign key checks also lock the actor (users) before the ticket.

**Lock order now.**

- Every event locks its ticket first (`SELECT ... FOR KEY SHARE`), then the foreign keys
  lock the actor: the same order as the mutations (ticket, then users).
- Only the first event of a batch waits for its ticket (`lock_timeout` 15 s): it holds no
  other ticket. Every later event runs in a savepoint under `lock_timeout` 200 ms, below
  PostgreSQL's `deadlock_timeout`; when its ticket is busy the batch ends there, commits
  (which releases its locks) and the next batch starts with that event. So the consumer
  never waits for a ticket while it holds another one.

**Retries.** `consumer.run_batch` runs a batch again after a deadlock (`40P01`), a
serialization failure (`40001`), a lock timeout (`55P03`) or a lost connection, with
jittered exponential backoff (`resilience.py`, 6 attempts). It is idempotent: the claim and
the marks are one transaction and a note is never written twice for one `event_ref`.
`drain(engine)` processes until nothing is pending and raises `EventFailedError` for an
event that fails for another reason (the batches before it are committed).

**The process never exits on an error** (`consumer.Consumer`, used by `__main__`):

- an event that fails for a non-transient reason is rolled back to its savepoint, stays
  pending (never skipped), is logged as `activity.event_failed` with its outbox and event
  id (never payload values) and is tried again after 2, 4, 8 ... s (at most every 5 min),
  while the other events go on;
- a pass that fails even after its retries (database down) is logged as
  `activity.consumer_pass_failed` and the loop goes on after a backoff of up to 30 s;
- logs are JSON on stdout (structlog).

**Metrics** (served on `/metrics` when `VIBESOAR_ACTIVITY_METRICS_PORT` is set, host
`VIBESOAR_ACTIVITY_METRICS_HOST`, default `127.0.0.1`):

| Metric | Meaning |
|---|---|
| `vibesoar_activity_consumer_retries_total{reason}` | Batches run again: `deadlock`, `serialization`, `lock_timeout`, `connection` |
| `vibesoar_activity_consumer_failures_total{kind}` | `event`: an event failed and is held back; `pass`: a pass gave up after its retries |
| `vibesoar_activity_consumer_lag_seconds` | Age of the oldest outbox event without its activity entry (0 when none) |
| `vibesoar_activity_consumer_pending_events` | Events without their activity entry yet |
| `vibesoar_activity_consumer_held_events` | Failed events waiting for their next attempt |

In compose the consumer, the reconciler, the audit writer and the other long-running
services also have `restart: unless-stopped`.
