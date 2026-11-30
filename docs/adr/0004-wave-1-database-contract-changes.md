# ADR 0004: Wave 1 database contract changes (RLS enabled not forced, outbox and audit split, append-only versions)

- Status: accepted. Part 1 superseded by migration `0010` (FORCE RLS, see below)
- Date: 2026-10-30
- Deviates from: backlog section 3 ("Events: domain events written to an outbox table, consumed by activity and audit writers"), VS-003 ("RLS prepared, enabled later in VS-011") and VS-014 ("edits keep the previous version in the audit trail")
- Introduced by: contract changes `429ee90` (migration 0004), `58060b4` (0006), `f321692` (0007)

## Context

The security reviews of VS-011, VS-012 and VS-014 found three weaknesses in the Wave 0 schema:

1. Row level security was prepared but not enabled, so the database did not enforce classification or need-to-know.
2. The application role `app_rw` could update and delete outbox rows. A compromised API could drop an event, or mark it as audited, before the audit writer saw it.
3. A comment edit was to "keep the previous version in the audit trail". But the audit writer deliberately drops free text (`textMd` and similar keys) from the 10-year log, so that client data does not reach the SIEM. The earlier text of an edited comment, possibly containing CID, would have been lost or would have leaked into the audit log.

## Decision

1. **RLS ENABLE, not FORCE** (migration `0004`). Row level security is enabled on `tickets` and `activity_entries` (later also `activity_entry_versions`). A row is visible when its classification ranks at or below `vibesoar.max_classification`, or when `vibesoar.ticket_grants` names the ticket. Both are set per transaction by the API (`get_authorized_session`). FORCE was not used, so the owner, which runs migrations and seeds, is not filtered. Consequence: **the owner, superusers and BYPASSRLS roles are not filtered, so the API must connect as a non-owner member of `app_rw`** (runbook, section 6).

   **Superseded by migration `0010`** (VS-011 review M6, VS-040 review L1): a NOLOGIN `vibesoar_owner` owns all objects and migrations run as it; RLS is FORCED on `tickets`, `activity_entries`, `activity_entry_versions`, `action_runs`, `access_sessions` and `outbox`, with ticket-scoped policies for `app_rw` and a `vibesoar.system_scope` setting for VibeSOAR's own writers. Superusers and the documented `vibesoar_backup` role still bypass RLS. Residual risk: `entities`, `entity_aliases` and `audit_log` have no RLS (see docs/threat-model.md).
2. **Outbox and audit split** (migration `0007`). The outbox has two independent consumers with their own marker column and their own database role. `app_rw` may insert events and set `activity_processed_at` only. `audit_append` may read the outbox and set `audit_processed_at`. Nobody but the owner can delete an event. Events that are for the audit trail only (sensitive reads, authentication, refusals) are inserted with `activity_processed_at` already set, so they never reach the activity feed. Not every event therefore yields an activity entry, but every event yields one audit record, and every ticket mutation yields one of each.
3. **Append-only comment versions** (migration `0006`). `activity_entry_versions` keeps the earlier text of an edited comment, under the same classification and RLS as the entry, and `app_rw` cannot update, delete or truncate it. `activity_entries.version` counts the edits. The outbox and the audit record carry only the version numbers and the SHA-256 of both texts, so the audit trail proves that an edit happened and what it replaced, without holding the text.

## Consequences

- In development every process connects as the owner `vibesoar`, so RLS is bypassed locally. This is an open medium finding. VS-040 is assigned to switch to FORCE with a separate migration owner and to fail `/readyz` when the API's role is the owner, a superuser or BYPASSRLS.
- `action_runs`, `access_sessions`, `entities`, `outbox` and `audit_log` have no RLS. The modules reach them only through a readable ticket. VS-040 either extends RLS or records the residual risk.
- System writers (detection, enrichment, the activity consumer) set `vibesoar.max_classification = 'cid'` for their own transactions, so they work under RLS.
- The audit writer needs a login that is a member of `audit_append`. It is a separate account from the API's.
- Who may read an edited comment's history is decided by RLS on `activity_entry_versions`, not by audit access.
