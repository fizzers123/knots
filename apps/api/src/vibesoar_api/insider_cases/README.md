# Insider risk cases (AN-022, ADR 0029)

An insider risk case is a ticket of type `insider_case` (`SEC-ITP-<n>`, title always "Insider risk case"). It opens only from a recorded trigger, its subject is a pseudonym (`Subject A`, `psn-<16 hex>`, random per case), and only HR and Legal together reveal who it is about, to named readers, for a limited time.

> **Decision support, not legal advice.** The legal statements are ADR 0029's reading of the cited texts (ArGV 3 Art. 26 and SECO's guidance, OR Art. 328b, FADP Art. 5 and 22, GDPR Art. 4(5) and 88). The bank's Legal, its DPO and the employee representatives decide. The shipped `insider` version is `validated: false`.

## One closed door (stop point 3, option B)

A case's content leaves the API **only through this module**, and only through the pseudonymising serializer (`pseudonyms.py`). Every generic ticket-bound route answers an insider case as a ticket that does not exist (404), to every caller, the owning team, a reveal holder and `auditor` included:

- `tickets.service.load` never loads an `insider_case` (every route that resolves a ticket through it: `getTicket`, `updateTicket`, `transitionTicket`, `assignTicket`, `listActivity`, the comment routes, `getAttachment`, `getTicketContext`, `getTicketLineage`, `getSignalRaw`, action runs, access sessions, reporting, tags, ...);
- `signals.service` never resolves a signal of an insider case (`getSignal`, `listSignals`).

`tests/insider_cases/test_route_sweep.py` calls every contract route with `{ticketId}` (and the signal routes) for a case, as five readers, and compares the answer with a ticket that does not exist. A new ticket-bound route is swept automatically. The module's own routes are swept too: every `insider_cases` route by `{ticketId}` (the start approvals of AN-044 included) answers a person who reads nothing of the case exactly as a case that does not exist. Allowlisted tags: `insider_cases` and `legal_holds` (ids and dates only). Six routes refuse a caller without the role before they read any ticket (403, the same answer as for a missing ticket): `getAccessReview`, `decideAccessReviewItem`, `listIdentityActionRuns`, `listLakehouseHuntTemplates`, `listLakehouseHunts`, `runLakehouseHunt`.

Raw Bronze rows are **not served at all**, not even to a reveal holder. File bytes leave only through `downloadInsiderCaseFile` (AN-061, below), never through `getAttachment` (the sweep checks it with a real file of the case).

## Routes

| Operation | Who | What |
| --- | --- | --- |
| `openInsiderCase` | the owning team (`dlp_incident`, `security_incident`, `whistleblowing_report`), a `hr_case_officer` (`hr_referral`), a `legal_counsel` (`legal_request`) | IRG1 to IRG8; never below the trigger's classification (AN-047, below); the subject link through `insider_subject_assign`; description and summary stored pseudonymised; a ticket trigger is a link (`insider_cases.trigger_ticket_id`), never the parent |
| `startInsiderCaseInvestigation` | the owning team | `open` to `investigating`; the caller becomes the assignee unless one of the team is; a whistleblowing case stays `open` until Legal approved its start (409 `legal_approval_missing`) |
| `requestInsiderStartApproval`, `decideInsiderStartApproval` | the owning team; Legal (`insider.start` of the `rbac` content, `insider.start_decide`) | AN-044, ADR 0029 IR2's trigger table: only a whistleblowing case, only while `open`; the request carries no text (the report stays in the whistleblowing system); one open request at a time (409 `request_pending`), none after an approval (409 `legal_approval_given`), none for another trigger kind (409 `legal_approval_not_required`); a `legal_counsel` of the step's group decides with a note (required, pseudonymised), never the requester, not even one who is also of the owning team (403 `self_approval`); after a rejection the team may ask again. Legal reads the case while the step waits (IR3). A version without `insider.start` decides no start (403 `insider_steps_missing`) |
| `referInsiderCase`, `closeInsiderCase` | the owning team | the outcome (`referred_hr`, `referred_legal` with the reference; `no_finding` with a rationale; the receiving reference and date of a referred case); closing ends every reveal |
| `addInsiderCaseComment` | the owning team | stored with every alias replaced; no files, no mentions; not on a closed or overdue case |
| `getInsiderCase`, `listInsiderCaseActivity` | the case's readers (IR3) | pseudonymised; one `insider.case_read` each (and one `insider.subject_read` for a reveal holder) |
| `getInsiderCaseEvidence` | the owning team only (never `auditor` or a case role) | attachment metadata (the file name pseudonymised for every reader, a reveal holder included), linked signals and enrichment sections, pseudonymised; Bronze rows counted only |
| `downloadInsiderCaseFile` | a holder of a running reveal of the owning team | the file's bytes (AN-061, below); 404 for everyone else |
| `getInsiderCaseStub` | SOC readers and the case's readers | id, type, state, team, dates, fixed title; not audited |
| `requestSubjectReveal`, `decideSubjectReveal` | the owning team; HR then Legal (`insider.reveal` of the `rbac` content) | readers of the owning team, HR or Legal (at most the version's `maxReaders`); never the requester, the opener or a reader decides; one rejection ends it; the DPO team is notified that a reveal happened (never whom) |
| `getCaseSubject` | a named reader of an active reveal | the identity, checked by the policy (`identity` level) and by `insider_subject_reveal`; one `insider.subject_read` |
| `requestCollection`, `decideCollection` | the owning team; Legal | a past window within `maxWindowDays` (IRG3, IRG6), checked again at the decision |
| `requestInsiderExtension`, `extendInsiderCase` | the owning team; Legal | within `maxExtensionDays` and `maxCaseDays` (IR6) |
| `raiseInsiderCaseClassification` | a person who works the case and is cleared for the new level (AN-054, below) | upward only (422 `classification_not_raised`), with a note (pseudonymised); any trigger kind; no four-eyes |

Every mutating route reads `InsiderDep` first (503 `insider_config_unavailable` without a loaded `insider` version, after authentication); the reads never read the domain. Refusals: 403 with the policy's reason (`details.floor` for IRG2 and IRG5), 422 for a floor or ceiling (`reason`, `floor`, `reasons`; `classification_below_trigger` and `trigger_classification_unknown` with `floor` `IR1`), 409 for the case's state (`case_not_open`, `case_not_investigating`, `case_not_referred`, `case_closed`, `review_overdue`, `legal_approval_missing`, `legal_approval_not_required`, `legal_approval_given`, `request_pending`, `request_decided`), 404 for what the caller may not see.

## Never below the trigger (AN-047, ADR 0029 IR1)

A case is classified at least as its trigger. The trigger's classification (`service.trigger_classification`):

| Trigger kind | Its classification |
| --- | --- |
| `dlp_incident`, `security_incident` | the incident's own, read in system scope (whether the opener reads it is the policy's, IRG5); an incident that does not exist has none |
| `hr_referral`, `whistleblowing_report`, `legal_request` | the opener's declaration `triggerClassification` (KNOTS holds nothing of the report; a whistleblowing case's start approval, AN-044, comes after the opening and has no classification); an incident trigger cannot declare one (contract validator) |

Without a classification: 422 `trigger_classification_unknown`. Below it: 422 `classification_below_trigger` (with `details.triggerClassification`). A body without `classification` gets the trigger's (at least `confidential`): a case from a `cid` trigger is `cid`. `insider.case_opened` carries `triggerClassification`. Nothing lowers a case's classification afterwards: `updateTicket` answers 404 for a case, the policy refuses `ticket.reclassify` and `ticket.reclassify_decide` on it, and the database refuses an unapproved lowering (migration 0005). A trigger raised later raises its case (AN-054, below).

**Who reads a `cid` case** (ADR 0029 IR3 amendment): the owning team's members cleared for `cid` on `insider_case` (`vibesoar_policy.classification.type_clearance`), for example E. Sutter. Her `cid` counts on the cases only (`ceiling_clearance`: her teams are all teams that own insider risk); `confidential` members read a `cid` case masked and do not work it. **The `masked` flag** (AN-063): every masked text comes with its object's `masked` (`InsiderCase.masked`: the reader is not cleared for the case; the trigger, the outcome, each reveal, collection, extension, start approval and raise, each file name and file read, each activity entry and signal for its own text). The text keeps the marker (`views.MASKED_TEXT`, `views.MASKED_REASON`) for API clients that read it; clients read the flag. HR and Legal not cleared for the case read the case flagged but the texts they decide on not (IR5). Tests: `test_classification_floor.py`.

## A case follows its trigger upward (AN-054, ADR 0029 IR1 amendment)

`follow.py`. `tickets.mutations.update`, the only path that raises an incident, calls `raise_cases_of` after the incident's raise, in the same transaction. Every case whose trigger is that incident (open, closed or deleted) and which sits below the new level rises to it, in system scope. A raise never commits without its cases. `raiseInsiderCaseClassification` does the same for one case, by a person who works it and is cleared for the new level, with a note. Nothing lowers a case.

What happens on each raise:
- the ticket's classification is set to the new level;
- one row is written to `insider_case_raises` (migration 0062; append-only; the note erased with the deleted case, never while a hold holds it);
- every approved reveal whose requester or a named reader is not cleared for the new level ends, each with one `insider.reveal_expired` (reason `classification_raised`);
- an uncleared assignee is unassigned;
- one `insider.case_raised` is written.

The `insider.case_raised` event:
- its actor is KNOTS for a trigger's raise, the person for an investigator's;
- its payload holds the levels, `source`, `triggerTicketId`, `raisedBy` (who raised the incident, or the person), `revealsEnded`, `previousAssigneeId` and `noteSha256`, never the note;
- its note's sentence names the levels and the trigger only;
- no notification is sent;
- it is not a system kind.

Readers without the new clearance read the case masked from then on, the raise's note included. `openInsiderCase` reads an incident trigger `FOR SHARE`, so a raise of the incident and an opening from it run one after the other. The case page shows each raise (`InsiderCase.classificationRaises`).

## A reveal holder downloads a case file (AN-061)

`files.py` and `service.download_file`. `GET /insider-cases/{ticketId}/files/{attachmentId}` serves a file of the case (`comment_attachments`, the trigger's evidence) when every check holds, else it answers 404, the answer of a file that does not exist:

- the caller reads the case at the `identity` level: a named reader (or the requester) of a running reveal, cleared for the case's classification. A raise to `cid` above a holder's clearance ends that reveal (AN-054), closing ends every reveal, and the reveal's end ends it;
- the caller reads the case's evidence (`signal.read` on the case): the owning team only. HR and Legal are refused even as named readers of the reveal (IR3: never the evidence payloads), and so are the auditor, the admin and the SOC;
- the database confirms the reveal (`insider_subject_reveal`);
- the file belongs to the case.

A legal hold does not block reading. A document that is not scanned clean answers 409 `attachment_not_available` with its `scanStatus`. A request whose `Sec-Fetch-Site` is neither `same-origin` nor `none` answers 403 `cross_site_refused` before anything is read (a request without the header passes). The route shares the mutation rate-limit buckets (`security.ratelimit.AUDITED_READS`), since every answer writes an audit record.

**The hash.** The bytes are hashed in memory and compared with the stored SHA-256 before the first byte leaves (a stored file is at most 20 MiB, an upload at most 10 MiB, so nothing streams). A mismatch answers 409 `file_hash_mismatch`, after one `insider.file_hash_mismatch` (audit outcome `failure`, the computed hash in the payload) and one system note ("… was refused the case file …: its bytes do not match their stored hash"), committed first, so the team sees it. The database already refuses such a row (`sha256_is_content`, the guard trigger); the check catches what bypasses them.

**The answer.** `Content-Disposition: attachment` always (an image too), named by the pseudonymised file name; the stored type only when it is in `INSIDER_FILE_MEDIA_TYPES` (PNG, JPEG, PDF, text/plain, CSV), else `application/octet-stream`; `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, CSP `sandbox; default-src 'none'`, `Cross-Origin-Resource-Policy: same-origin`.

**The record.** Each download is one `insider.file_read`, committed before the bytes leave:

- the audit record is a sensitive read: the action ends in `_read` (the read guard of `e2e/src/readGuard.ts`), and the aggregate is `insider_case` like `insider.case_read`, so `searchAuditRecords` finds the downloads by `action`, and beside the case's reads by `resource=insider_case:<id>`. The payload holds the attachment, entry and reveal ids, the pseudonym id, the content's SHA-256, size and type, `readAt`, and the file name's SHA-256 only;
- one system note in the case's activity: "<who> downloaded the case file <pseudonymised name> under a reveal". The module writes it, linked to the event by `event_ref`, as a comment is, so the name never enters the audit payload;
- the reveal's use: `RevealRequest.fileReads` on the case lists every download under that reveal (who, which file by its pseudonymised name, when, the hash), from the append-only outbox. HR, Legal, the auditor and the team read it wherever they read the reveal. Only a holder's reads while the reveal ran count.

The audit export has no filter for sensitive reads (it pages by sequence); that filter is a follow-up.

## The serializer (`pseudonyms.py`)

It replaces the subject's user entity id and every alias the directory knows (login, UPN, mail and proxy addresses, display names with and without the parenthesised login, given name with surname, `entity_aliases`) and the subject's devices (an edge between the user and a `device` entity) as `Subject A's device n`, case-insensitively, with any white space between words, longest first, inside longer tokens too. Entity references become `psn-<16 hex>` and `psn-<16 hex>/device-<n>`. It runs on every write and again on every read without a reveal.

Who the subject is stays in `insider_case_subjects`: the server finds them per request with `insider_subject_match` (the server's own check of 0050) by bisection over candidate user entities (the case's and the trigger's first). The answer is never returned, logged or written (the threat model's residual: the application login can test candidates).

## Earlier cases and the key

`HMAC-SHA256(key, subject entity id)` (`subject_key.py`). The key comes from the secrets provider (`VIBESOAR_SECRETS_PROVIDER`, reference `VIBESOAR_INSIDER_SUBJECT_KEY_REF`, default `insider/subject-key`, at least 32 characters); without it nothing opens (503 `insider_subject_key_unavailable`). Only the owning team sees `earlierCases`.

## Events and notifications

One event per mutating call on the case (one audit record and one activity entry): `insider.case_opened`, `.investigation_started`, `.referred`, `.closed`, `.reveal_requested`, `.reveal_decided`, `.collection_requested`, `.collection_decided`, `.extension_requested`, `.extended`, `.extension_rejected`, `.start_requested`, `.start_decided` (AN-044; the note as SHA-256), `.case_raised` (AN-054; the note as SHA-256), `.reveal_expired` (a reveal ended by a raise or the worker), `.file_read` and `.file_hash_mismatch` (AN-061, a GET: the note is written by the module and linked by `event_ref`), and `comment.created` (the comment is the activity entry). Payloads carry ids, kinds and SHA-256 of free text, never the subject. Notifications are a kind (`insider_decision`, `insider_reveal_granted`) and ids only.

## Tests

`apps/api/tests/insider_cases/` against a scratch database, under the demo's insider `rbac` version (`config/rbac/next/`) and `insider` version 1, with people built from the contract roles (the realm's case roles of AN-026 match them): opening and every floor, the reveal and its expiry on a frozen clock, the workflow, Legal's approval of a whistleblowing case's start (`test_start_approval.py`: none, requested, rejected, approved; four-eyes with a person who is both of the team and Legal; the notification), comments, collections and extensions, the route sweep, the pseudonymisation property test (`test_pseudonymisation.py`), holds and audited reads, and the classification floor (`test_classification_floor.py`: every trigger kind refused below, passing at or above, refused without a classification; `updateTicket` and the database never lower a case of any kind; the investigator reads and works a `cid` case, a `confidential` member reads it masked), the download of a case file (`test_file_download.py`, AN-061: the holder downloads with the hash checked, one audit record and one activity entry; the read is found by action and by case in the audit trail, on the reveal's `fileReads` and in the activity, as Legal, the auditor and the team read them; the team without a reveal, HR, Legal, the auditor, the admin and the SOC are refused, HR and Legal as named readers too; refused after the reveal ends, after closing and after a raise to `cid`; a hash mismatch refused, audited and noted; a legal hold does not block it; the type allowlist and the scan status; another site refused; another case's file and `getAttachment` answer nothing), and the case following its trigger (`test_case_follows_trigger.py`, AN-054: an incident raised to `cid` raises every case it triggered, closed and deleted ones too, and a `confidential` member then reads it masked; a lowered incident changes no case; one audit record and one activity entry per raise and per ended reveal; an uncleared reader's reveal ends and an uncleared assignee is unassigned; the investigator's raise with a pseudonymised note, its hash only in the audit record, never lower or sideways, refused to the uncleared and to outsiders; the write guard and the mutation limits).
