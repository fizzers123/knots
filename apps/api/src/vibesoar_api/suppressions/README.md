# Suppressions (`vibesoar_api.suppressions`, FT-030, ADR 0025)

The suppressions the SOC sets inside the guardrails of the configuration domain `detection` ([`config/detection/`](../../../../../config/detection/README.md)). Step 2a built the records and their service; step 2b the routes, the approvals and their inbox items, the review, the kill switch, the evidence report and the impact report's detection lines. The sweep runs in the worker ([`vibesoar_worker.suppressions`](../../../../worker/src/vibesoar_worker/suppressions/README.md)). Step 2c added the incident's context (`getSuppressionContext`), the kill switch's dry run, the UI ([`apps/web/src/suppressions/`](../../../../web/src/suppressions/README.md)), the demo data and the e2e spec.

## The records (migrations 0042 and 0044)

| Table | What it holds |
| --- | --- |
| `suppressions` | `SUP-<n>`: the creating ticket (its home), the creator, the closed scope, the derived width, the outcome, the reason (plain text), the start, the expiry, the renewals, the guardrails version, the state and, when suspended, why; since 0044 the waiting renewal (`pending_revision`), the expiry the reminder was sent for, and the last review (who, when, the note). A trigger keeps the state machine; never deleted; forced RLS following the creating ticket |
| `suppression_revisions` | per revision: the scope as canonical JSON and its SHA-256, the 30-day preview and its hash, the approval steps the request needed, the roles its requester worked in; insert-only |
| `approvals` (subject `suppression`) | one row per decision, subject `SUP-<n>:<revision>`, step 1 `peer`, 2 `soc_lead`; written when a person decides, so a lapsed request leaves nothing pending |
| `suppression_matches`, `suppression_match_days` | every match, and the daily digest the worker writes; insert-only |
| `suppression_reviews` | every review trigger (a later true positive, a flagged match with its note, the volume of a day, a suspend-all with its reason), unique per suppression and reference; insert-only |

## The routes (tag `suppressions`)

| Route | Who | Event (one audit record, one note on the creating ticket) |
| --- | --- | --- |
| `previewSuppression` | anyone who may create | none: a read. Counts per day and disposition over 30 days of the source's signals (at most `VIBESOAR_SUPPRESSIONS_PREVIEW_MAX_ROWS`), up to 50 readable unlinked signal ids, the steps and refusals a request would get (with an expiry; without a `ticketId` as for a new open problem ticket of the caller's detection or UEBA team, step 2c) |
| `createSuppression` | `suppression.create` (`work`) within the role's width | `suppression.requested`; stores the preview, its hash and the steps; `suppression_approval` to the peers |
| `decideSuppression` | `suppression.approve` (`analyst_l2`, `soc_lead`), never the creator or a renewal's requester, one step each. The peer step: in a detection or UEBA team; the SOC lead step: a `soc_lead` of the `detection` owner team (FT-092, ADR 0025 Q1: `owner_for(settings, DETECTION)`, `VIBESOAR_CONFIG_DETECTION_OWNER_GROUP`, the demo's `soc-leads`; `gate.DOMAIN_OWNER_ROLES`), else `approver_lacks_role` | `suppression.approved`, `.rejected`, `.renewed`, `.renewal_rejected`. Bound to the revision, its scope hash and its preview hash; the steps are the stricter of the request's and today's guardrails; the last required approval activates it after every guardrail again |
| `renewSuppression` | `suppression.renew` (`work`), within `renewal.windowDays` | `suppression.renewal_requested`; a new revision with a fresh preview; from `suspended` it needs the SOC lead step, and so does a renewal requested while active once a review trigger or the kill switch suspended the record before its last approval (the steps are computed on the state at the decision; FT-090) |
| `endSuppression` | the creator, or a SOC lead | `suppression.ended` |
| `withdrawSuppression` | the creator (or a renewal's requester) | `suppression.withdrawn`, `.renewal_withdrawn` |
| `reviewSuppression` | `suppression.review`: a SOC lead other than the creator, with a note. Resuming takes what the SOC lead step takes (FT-090): a SOC lead of the `detection` owner team (else `reviewer_lacks_role`) whose own user entity the scope does not name (else `self_scope`); ending it takes any SOC lead | `suppression.resumed` (within the guardrails in force, expiry unchanged) or `suppression.ended` |
| `flagSuppressionMatch` | `suppression.flag_match` on a match the caller reads | `suppression.review_required`: suspended at once (Q3); `suppression_review` to the SOC leads |
| `suspendAllSuppressions` | a SOC lead | one `suppression.suspended` per suppression, on each creating ticket. With `dryRun` (NFR-16) the same check and selection without a lock or a write: it names what a real call would suspend, for the confirmation; no event |
| `getSuppressionContext` | whoever reads the work item (`?ticketId=`) | none: a read. The signals of the last 30 days a suppression hid (`suppressed` matches) on the entities of the work item's signals (and what they resolve to), per suppression and entity; only suppressions the caller may read, at most 200 lines |
| `listSuppressions`, `getSuppression`, `listSuppressionMatches` | `suppression.read` on the creating ticket (`involved`; `soc_lead` and `auditor` global) or `suppression.approve` | none |
| `getSuppressionEvidence` | `suppression.evidence_read` (`auditor`, `soc_lead`) | `suppression.evidence_read`: one audit record, no note (no single ticket), committed before the answer |

Every refusal answers with `details.reason` and `details.reasons` (codes of `SuppressionRefusalReason`, never a value): 422 for a guardrail (`scope_too_wide_for_role`, `renewal_too_early`, `guardrails_unavailable`, ...), 403 for who (`approver_is_creator`, `approver_lacks_role`, `approver_already_approved`, `self_scope`, `not_the_creator`, `end_not_allowed`, `reviewer_is_creator`, `reviewer_lacks_role`), 409 for the state (`state_not_allowed`, `binding_mismatch`, `renewal_pending`, `already_flagged`). Payloads hold ids, counts, states, dates, the width, hashes and reason codes, never the reason, a note or an entity's name.

Every route that changes something commits before it answers (AN-064): the request's session commits only after the response is sent (`kernel/db.py`), so the approver's read right after a creation once found no row yet and answered 404 (`21-suppressions`, AN-090 step B). The preview and the reads leave the commit to the session.

Rate limits (NFR-11), per user and minute: every change shares `VIBESOAR_SUPPRESSIONS_MUTATIONS_PER_MINUTE` (20), the preview has `VIBESOAR_SUPPRESSIONS_PREVIEWS_PER_MINUTE` (6), reads `VIBESOAR_SUPPRESSIONS_READS_PER_MINUTE` (120).

## The other entry points

- `inbox.inbox_items`: `listApprovalInbox` lists the suppression steps the caller may fill now (subject `suppression`, decided with `decideSuppression`), with the same rules as the decision: a SOC lead of the owner team gets the SOC lead step, though K. Zimmermann is in no detection team (FT-092). The item's title is the creating ticket's as `serialize` shows it to the caller (CID masked without need to know, named in `maskedFields`), never the stored title, and a `cid` one is read-audited with the rest of the inbox (AN-083 security fix: a ticket raised to `cid` after the request kept its title from a SOC lead who reads it without working it; `test_inbox_masked.py`).
- `impact.detection_lines`: the impact report of a `detection` version adds the 30-day replay of the standing rules per source, kind and severity (`standing_replay`) and the active suppressions the candidate puts outside its guardrails (`active_suppression`).
- `settings.readiness_checks`: `/readyz` carries `suppressions: disabled` while `VIBESOAR_SUPPRESSIONS_ENABLED=false`.

## Tests

`apps/api/tests/suppressions/`: `test_rules.py`, `test_owner_team.py` (who fills the SOC lead step), `test_preview_impact.py` and `test_context.py` (the context lines, the signal filter) without a database; against a database `test_service.py`, `test_routes.py` and, since FT-092:

- `test_review_bypass.py` (FT-090's review): a renewal pending before a flag or the kill switch needs the owner team's SOC lead to resume the record, a renewal of an active record still needs the peer only, and a resume is refused to a SOC lead outside the owner team or named in the scope, while ending stays open;
- `test_followups.py`: the SOC lead step both ways over HTTP (the owner team's SOC lead decides it; a SOC lead outside it, an L2 analyst and the creator are refused, each with its reason code; the owner team alone never fills the peer step), the suppression inbox over HTTP (each person sees the step they may fill now, bound to the revision and its hashes), and the sweep's true-positive scan of an incident raised to `high` through `updateTicket`;
- `test_commit_before_answer.py` (AN-064, harness `committing.py`): the production session on a scratch database of its own as `app_rw`, the routes without the middleware; another person reads while the answer's last chunk is being sent, before the session's own commit could run. 200 rounds of create (the peer reads it, the worker's sweep runs beside it), approve (the creator reads it active), a true positive (it stays readable, suspended) and end; once each withdraw, renew and its approval, flag, review (resume and end) and the kill switch; a lapsed request and an expired suppression answer 200 with their state;
- `test_shadow_window.py`: a `detection` version synced and deployed to TEST over HTTP opens the window, and the worker's shadow evaluation counts into it, closes it `completed` and opens the next one.
