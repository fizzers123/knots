# Legal holds (AN-024, ADR 0029 IR7)

A **legal hold** (`LH-<n>`) is a record, not a ticket. Legal orders it over one or more tickets of any type (an incident, a breach, an insider case), and it freezes their evidence until a second person releases it.

> **Decision support, not legal advice.** Legal orders and releases a hold; KNOTS records it and makes its own delete paths obey it. External holds (a mailbox, a OneDrive, a device image) are done in the product and tracked here as tasks (ADR 0029 Q8 A).

## Routes

| Operation | Who (`rbac` content) | What |
| --- | --- | --- |
| `orderLegalHold` | `legal_counsel` (`legal_hold.order`) | Legal's reference, a reason, the tickets; with their children and links by default |
| `listLegalHolds` | `legal_counsel`, `auditor` (`legal_hold.read`) | by ticket and status, newest first; one `legal_hold.read` audit record per hold returned |
| `addLegalHoldTask`, `confirmLegalHoldTask` | `legal_counsel` (`legal_hold.task`) | an external hold by product and object; confirmed once, with the product's reference |
| `requestLegalHoldRelease` | `legal_counsel` (`legal_hold.release_request`) | one open release at a time, with a reason; 503 `insider_config_unavailable` for a hold over an insider case while no `insider` version is loaded (after the policy) |
| `decideLegalHoldRelease` | the release step of `legalHolds.release` (`legal_hold.release_decide`) | four-eyes: never the requester of the release, never the orderer of the hold; the same 503 for a hold over an insider case |

Baseline `rbac` version 1 names none of these actions, so nobody orders, reads or releases a hold until a version like `config/rbac/next/` is promoted (NFR-04). That version's release step is a second `legal_counsel` of `legal`; the DPO (`{ roles: [approver], scope: group, group: dpo-ch }`) is the content alternative of IR7. The `legal_counsel` role reaches the demo realm with AN-026.

Refusals besides the policy's (409 unless noted): `hold_released`, `release_pending`, `no_open_release`, `task_confirmed`, `hold_too_large`, and 403 `release_requester` and `hold_orderer`: the API refuses the four-eyes cases itself, before the policy (`self_approval`) and the database (`ck_legal_hold_releases_four_eyes`, `legal_hold_releases_guard`) would.

## What a hold holds

`collect.py`, in system scope after the policy allowed the order (a `legal_counsel` holds tickets they never read, IR3):

- **Tickets:** the ordered ones; with `includeLinks` the parent of each, the work items a held security exception covers and the trigger incident of a held insider case (`LINK_SOURCES`; one way only, never from an incident to a case, AN-022); with `includeChildren` every descendant of all of them. At most 50 (`hold_too_large`).
- **Attachments, linked signals, action-run results** of those tickets (`legal_hold_objects`).
- **Bronze rows and enrichment snapshots**, by the database in the same transaction (`legal_hold_take`, migration 0053): the held signals' Bronze rows and the rows the tickets' context sections were answered from (`bronze_refs`), copied into `bronze_evidence` at once; each context section copied into `legal_hold_snapshots` (no grant to `app_rw`: nobody reads it in this run).
- **Activity** is append-only already.

The answer carries the held ticket ids and the counts per kind (`objectCounts`), never the objects.

## Events, audit and activity

Every order, task, confirmation, release request and release decision writes one outbox event **per held ticket**: one audit record and one activity entry on each ("placed this work item under legal hold LH-3"). Kinds: `legal_hold.ordered`, `.task_added`, `.task_confirmed`, `.release_requested`, `.release_step_approved`, `.release_rejected`, `.released`. They are written in system scope with the person as actor, since the outbox check (migration 0040) refuses a person's event on a ticket outside their scope. Payloads carry no free text: Legal's reference, reasons, a task's object, the product's reference and notes are SHA-256 only.

## Every delete path

Found by searching `apps/` and `packages/` for deletes of ticket-linked rows (2026-11-17):

| Path | What it deletes | What AN-024 does |
| --- | --- | --- |
| Bronze purge (`vibesoar_layers.retention.purge`, `bronze_purge`) | whole UTC days of `bronze_events`, canary rows after 2 days | `bronze_purge` copies held rows into `bronze_evidence` before their day goes; the canary delete skips held rows (migration 0053) |
| Signal purge (`vibesoar_worker.signals.retention.purge_unlinked`) | unlinked signals after 90 days | never selects a held signal; the `signals` delete guard refuses one anyway |
| Attachment removal | none exists: `app_rw` cannot delete `comment_attachments` (0026); files go only with their comment or ticket, which nothing deletes | `vibesoar_attachments.ensure_removable` for any future path; the `comment_attachments` delete guard refuses a held attachment or one of a held ticket, cascades by the owner included |
| Ticket deletion | none exists in KNOTS (test fixtures only) | the `tickets` delete guard; `legal_hold_objects.ticket_id` has no cascade either |
| Insider retention sweep (AN-022, `vibesoar_worker.insider`) | the subject link, evidence copies, enrichment sections and texts of a closed case | `vibesoar_layers.retention.may_delete_tickets` first; `insider_subject_forget` (0050) and `insider_case_forget_evidence` (0056) refuse a held case; the `bronze_evidence` and `context_sections` guards refuse held rows |
| Breach retention (ADR 0028) | none yet | seam: the same `may_delete_tickets` |
| Enrichment refresh (`vibesoar_worker.enrichment.store`) | nothing: it upserts `context_sections` (`ON CONFLICT DO UPDATE`), never deletes | the snapshot keeps the section as it was at the order; the `context_sections` guard refuses a delete of a held ticket's section |
| Comment edits (`activity.service.update_comment`) | nothing: earlier texts go to `activity_entry_versions`, files never change | none needed; the `activity_entries` guard refuses a delete on a held ticket |

The delete guards (`BEFORE DELETE`, migration 0053) cover `tickets`, `comment_attachments`, `signals`, `bronze_evidence`, `action_runs`, `context_sections` and `activity_entries`. Each looks up `legal_hold_active(kind, id)` and the row's ticket through `ix_legal_hold_objects_object` (an index scan, shown by `test_the_guards_use_the_object_index`). Measured on the dev server (2026-11-17, 10,000 unheld rows, two runs each): the signal purge 0.43 s with the guard and 0.23 to 0.27 s without it; a delete of 10,000 `bronze_evidence` rows 0.28 s with and 0.01 s without (evidence is deleted only with its work item).

Every current delete on those tables, apart from the purges above, is a test fixture on unheld rows: `DELETE FROM tickets` resets (`apps/worker/tests/{canary_runs,signal_intake,detection,suppression_sweep}/conftest.py`, `packages/db/tests/test_migrations.py`), `delete(Ticket)` and `delete(ContextSection)` in `apps/worker/tests/{enrichment,vulnerability_priority,inventory_sync}/`, `DELETE FROM signals` and `DELETE FROM activity_entries` resets, `TRUNCATE` resets (row triggers do not fire on `TRUNCATE`), and the refusal checks of `test_layers_schema.py` and `test_comment_attachments_schema.py`. None holds a hold, so none is refused. A test that orders a hold uses a database of its own or a rolled-back transaction: a hold is never deleted, and its `legal_hold_objects` rows keep their tickets (no cascade).

## Tests

- `apps/api/tests/legal_holds/`: the routes against a scratch database, under baseline version 1 (nobody) and the demo's insider `rbac` version (`config/rbac/next/`, the `legal_counsel` people built from the contract roles, as the realm has them since AN-026);
- `packages/db/tests/test_legal_hold_checks_schema.py`: migration 0053 (`legal_hold_take`, the purge with and without a hold, the canary delete, the guards, the index, down and up again);
- `apps/worker/tests/legal_hold_purge/`: the signal purge, the Bronze purge through the worker, and the retention seams (a database of its own, since these purges commit);
- `packages/attachments/tests/test_removal.py`: the removal check.
