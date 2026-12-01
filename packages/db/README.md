# vibesoar-db

The PostgreSQL 16 schema, Alembic migrations and seed scenarios. Value sets come from `vibesoar_contracts.enums`. They are stored as text with named CHECK constraints, so a new value needs a migration but never a type change.

## Commands

```sh
make db-up                    # postgres and keycloak in Docker
uv run vs-db migrate          # upgrade to head (also creates the queue schema)
uv run vs-db current          # print the current revision
uv run vs-db seed demo        # run a seed scenario (demo, smoke)
uv run vs-db login-roles      # create or update the vibesoar_app, vibesoar_worker and vibesoar_audit logins (make db-roles)
uv run vs-db downgrade base   # drop everything again (development only)
```

The connection comes from `VIBESOAR_DATABASE_URL` (see `.env`). The worker's `/readyz` stays at 503 until `vs-db migrate` has run. In the container stack, the one-shot `migrate` service runs it before the API and worker start.

## Migrations

| Revision | Contents |
|---|---|
| `0001` | All 22 tables, indexes, CHECK constraints, `ticket_number_seq` (starts at 50000), `pg_trgm` |
| `0002` | Roles, grants, the append-only trigger on `audit_log`, the prepared row-level-security policies |
| `0003` | The Procrastinate 3.10.0 queue schema, vendored as SQL in `migrations/sql/` |
| `0011` | KNOTS (KN-003): ticket columns `closed_at`, `due_at`, `source`, `requested_for_id`, `outcome_text`, `report_outcome`; trigger `tickets_track_changes`; keyset indexes per sort; tables `ticket_watchers`, `ticket_services`, `finding_details`, `exception_details`, `advisory_applicability`, `services`, `service_instances`, `signals`, `signal_intake_counters`, `flows`, `flow_versions`, `flow_runs`, `automation_rules`, `automation_runs`, `shift_handovers`; `activity_entries.visibility`, `approvals.assigned_to`, `users.manager_id`; `signal_stats()`. See "KNOTS tables" below |
| `0012` | KN-013 review: `signal_stats()` recreated as `VOLATILE` (it calls `set_config`; same body and grant); table `signal_source_cursors` (where the signal intake continues per source: publication time and the ids processed at that time; no RLS, no business data) |
| `0017` | SIMPLE (SM-001, ADR 0016): `flows.stage` gains `detect`, `score`, `assess`, `triage`; `flows.decision_point` (exactly for those stages, never with a source); table `decisions` (one decision per request: point, subject, status `pending`/`decided`/`fallback`/`failed`, the producing flow version by value, the fallback reason, the record, the input while pending only, attempts and lease, `testing` with its canary run; CHECKs for each rule; `app_rw` inserts, reads and updates only the worker's columns, never deletes; no RLS, no foreign keys). Chained on `0015` here; re-chained after `0016_role_activations` at merge |
| `0018` | GP-011: `topology_counts(since)`, counts for Admin → Topology across row level security without system scope (work items by type, action runs by action and status, automation runs, context fetches by connector, kind and status; `testing` items excluded); owner-only SELECT policies `<table>_topology_counts` on `tickets`, `ticket_tags`, `action_runs`, `automation_runs` that hold only while `vibesoar.topology_counts` is on. See "Counts without rows" below |
| `0019` | CF-001 (ADR 0017): configuration as versioned content. `config_versions` (one version of a domain, `rbac` first: commit, content hash, compiled value and its hash, status; content columns insert-only and the compiled value written once by trigger and column grants; the status state machine `CONFIG_STATUS_TRANSITIONS` by trigger; CHECKs for four-eyes, the change item from TEST on (a justification since 0022), at most one version in TEST and one in PROD per domain), `config_checks` and `access_impacts` (insert-only), `access_test_runs` and `config_shadow_evaluations` (results only while running; shadow counts never go down), `config_activations` (append-only even for the owner), `config_loads` (only `last_seen_at` moves). `users.clearance`, `users.group_ids`, `users.groups_synced_at` (from validated tokens); `tickets.policy_version`, `action_runs.policy_version`; `approvals.subject_type` gains `config_version`. No RLS (no business data), no foreign keys to people. Tests: `test_config_schema.py` |
| `0020` | CN-001 (ADR 0018): connectors and actions as versioned content. `connector_versions` (one version of a definition `connectors/<id>/`, and of a request notebook as `<capability>--<stem>` (NB-015): commit, content hash, compiled definition and its hash, script hashes, `reads_changed`/`actions_changed`/`owner_approval_required`, status; content columns insert-only and the compiled value with its hashes and change flags written once by trigger and column grants; the status state machine `CONNECTOR_STATUS_TRANSITIONS` by trigger; CHECKs for four-eyes, the change item from TEST on (a justification since 0022), an action change always needing the owner approval, the baseline changing nothing, no definition for `cyberark`, `entra-pim` or `portal`, at most one version in TEST and one in PROD per connector), `connector_checks` (insert-only), `connector_test_runs`, `connector_scenario_runs` and `connector_shadow_runs` (results only while running; shadow counts never go down), `connector_activations` (append-only even for the owner; kinds `promote`, `rollback`, `baseline`, `upgrade`, `break_glass`, `stop`, `resume`; a resume names its stop and is never by who stopped, K18), `connector_loads` (only `last_seen_at` moves). `action_runs.planned_connector_version`, `connector_version`, `implementation`, `content_sha256` (`NULL`: code; `action_runs` keeps its RLS); `approvals.subject_type` gains `connector_version`. No RLS on the new tables (no business data), no foreign keys to people. Tests: `test_connector_content_schema.py` |
| `0021` | LY-001 (ADR 0019): Bronze, Silver, Gold. `bronze_events` (one row per committed intake item: canonical payload as `text` with `lz4` and its SHA-256, outcome, step, connector and flow versions, the source's ceiling as classification; range-partitioned by UTC day, `bronze_events_p<yyyymmdd>`, primary key `(received_at, id)`; content insert-only for everyone, only `shipped_at` moves once; `app_rw` never deletes, truncates, detaches or drops; forced RLS: system scope, or one linked row of a readable work item within clearance through `vibesoar.bronze_raw`; partitions owned by the owner alone, forced RLS without policies), `bronze_evidence` (rows of linked signals kept with their work item, insert-only, same RLS), `bronze_seals` (append-only even for the owner), `bronze_counters` (counts never go down), `layer_conformance_reports` and `layer_backends` (append-only even for the owner; an activation needs the matching passing, signed deployment report, a second admin and an owner approver who is neither), `layer_shipments` (reconciled once), `reprocess_runs` (never decided by the requester, status machine, counts never go down). Functions (`SECURITY DEFINER`, `app_rw` only): `bronze_stats(from, to)` (counts per source and day without system scope), `bronze_lineage(ids)` (metadata of linked items, never the payload), `bronze_purge(before, testing_before)` (evidence copy, then detach and drop whole days; canary rows after 2 days; bounds 1 and 2 days), `bronze_ensure_partitions(from, days)` (7 days ahead at migration time). `shadow_runs.recorded`, `window_from`, `window_to`; `signal_flow_origins.reprocessed`; `decisions.input_refs`; `context_sections.connector_version`; `approvals.subject_type` gains `layer_backend`. `vibesoar_db.migrate.include_name` skips the partitions. Tests: `test_layers_schema.py` |
| `0022` | BD-001 (ADR 0017 C7, ADR 0018 K15, ADR 0019 L9 and L14): a mandatory justification instead of a change work item. `change_ticket_id` becomes `justification` (`text`) on `config_versions`, `connector_versions`, `reprocess_runs` and `layer_backends`; the `SVC-REQ` format checks become `ck_<table>_justification_is_plain_text` (trimmed, 20 to 2000 characters, no control character), `deployed_with_change_item` becomes `deployed_with_justification`. An existing id becomes the text `Change work item <id>` (a type change with `USING`: no row trigger fires, the append-only tables stay untouched). The downgrade turns those texts back into ids and refuses, changing nothing, while any justification is free text |
| `0024` | LY-040 (security review of ADR 0019 sections 3.2 to 3.5): `app_rw` loses `INSERT` on `bronze_evidence` and `bronze_evidence_system` becomes `SELECT` only (only `bronze_purge()` writes evidence); trigger `bronze_seals_check` (`AFTER INSERT`, every login): a seal only of an hour that has ended, dated with the transaction's `now()`; `bronze_purge` and `bronze_ensure_partitions` get `lock_timeout = 2s`, so their `ACCESS EXCLUSIVE` never queues the intake behind a long reader. Hardening 0023: `ck_connector_activations_switch_names_previous` lets only a connector of `OPTIONAL_CONNECTORS` (as at this revision: `databricks-lakehouse`) promote without a previous version, and trigger `connector_activations_first_promotion` refuses that unless the connector has no earlier activation (advisory lock per connector). Tests: `test_layers_review_schema.py`, `test_first_promotion_schema.py` |
| `0025` | RD-001 (ADR 0020 U4): `assignment_groups.topic` (`detection_response`, `network_firewall`, `identity`, `exposure`), `NOT NULL` with `ck_assignment_groups_topic`. Existing rows backfilled by capability (`detection`, `orchestration`, `ueba`, `sandbox` → `detection_response`; `firewall_policy` → `network_firewall`; `identity`, `ticketing` → `identity`), `vulnerability-management` explicitly `exposure`. Trigger `assignment_groups_default_topic` (`BEFORE INSERT`): an insert that names no topic gets that default of its capability (the routing groups, the smoke seed); a named topic is kept, and `exposure` is only ever named. The demo seed names every team's topic. Tests: `test_team_topics_schema.py`, `tests/seed_demo/test_team_topics.py` |
| `0026` | AT-001 (ADR 0023 A6): `comment_attachments`, the files of a comment (`content` `bytea`, sniffed `media_type`, `kind`, `size_bytes`, `sha256`, width and height, `scan_status`, `scanner_signature`, `created_by`). CHECKs: size and SHA-256 are those of `content`, at most 20 MiB stored, an image is PNG or JPEG with dimensions and `not_needed`, a document has none and is scanned, a signature exactly when infected, a safe file name unique per comment. Insert-only for `app_rw`; only `scan_status` and `scanner_signature` are updatable (column grants), only in system scope (policy `comment_attachments_scan`: the worker), only `scanning -> clean | infected | failed` and `failed -> scanning | clean | infected` (trigger `comment_attachments_guard`, every role). Forced RLS, policies `TO app_rw` only: visible exactly when its activity entry (the `activity_entries` policies) and its work item (the `tickets` policies) are; an insert needs a visible comment of the same work item and starts `not_needed` or `scanning`. `readonly` has no grant. Tests: `test_comment_attachments_schema.py` |
| `0027` | NB-002 (ADR 0021, ND3 to ND13): notebooks. `bronze_events` and `bronze_evidence` take the broker's steps `intake`, `request`, `shadow`: such a row has no outcome (`outcome` nullable exactly for them), names its declared request, and may be a metadata-only seal (no payload without a drop reason when Bronze recording is off, or a transport reject with hash, size and reason, never its payload); legacy rows keep every rule of 0021. `bronze_outcomes` (the outcome the intake decides later for an `intake` item, one per item, by `flow`, `builtin` or `builtin:detection`; insert-only for everyone, only `bronze_purge` deletes the outcomes of the days it drops and keeps those of evidence; forced RLS like Bronze: system scope, the raw view of its item, the owner's functions); `bronze_stats`, `bronze_lineage` and `bronze_purge` read it, `bronze_stats` leaves shadow rows out. `kernel_leases` (holder and heartbeat per `intake:`, `requests:` and `gold:` kernel; a takeover only after 15 s) and `kernel_calls` (params and their hash, classification, a deadline of at most 10 minutes, then one status update from `pending`: `answered` or `failed` by the lease holder, never after the deadline, `expired` after it; only final calls are deleted; `NOTIFY knots_kernel_calls` / `knots_kernel_answers` with ids only; forced RLS: system scope, a person's transaction submits within clearance and reads back only the call named in `vibesoar.kernel_call`). `silver_records` and `gold_records` (dataset, key, record, SHA-256, classification and need-to-know topic, version, notebook version; written in system scope only, upserted to the next version, classification and topic never lowered, never deleted by `app_rw`; forced RLS by `vibesoar.max_classification` and `vibesoar.need_to_know`). `gold_equivalence_runs` (finished runs only) and `capability_switches` (a switch to `gold` names a passing run of its Gold version, finished within 24 h, requested by another person), both append-only even for the owner; `orchestration` never. `flows` gains `capability_id`, `notebook_kind` (a flow kind), `notebook_stem` (the kind's prefix; one flow per notebook) and `moved_from_path`, a moved flow's path is `capabilities/<capability>/<stem>.ipynb`; `flow_versions` gains `requests_sha256`, `manifest_sha256`. The downgrade refuses while Bronze holds broker rows. Tests: `test_notebooks_schema.py` |
| `0040` | FT-080: the outbox refuses forged events. `outbox_append` checks, outside system scope, that an event's ticket is one the session sees and, once the session declares `vibesoar.actor_id`, that the actor is that person or `NULL`; the system kinds (`outbox_system_kind`) need system scope and, once `outbox_system_logins` lists a login, a listed login or the owner role (`vibesoar_db.outbox`). `app_rw` reads `outbox_system_logins`, never changes it |
| `0046` | FT-090 (security review, FT-R6): `outbox_system_login()` reads `public.outbox_system_logins` under a fixed `search_path = public, pg_temp`, so a temporary table of the same name never registers a login. Test: `tests/test_login_roles.py::test_a_temporary_table_never_registers_the_api_login` |
| `0050` | AN-020 (ADR 0029 IR1, IR3 to IR5, IR7; after AN-032's `0049`): the ticket type `insider_case` and its closed state, the approval subjects `insider_reveal`, `insider_collection`, `insider_extension`, `legal_hold_release`, the roles `hr_case_officer` and `legal_counsel` in `ck_users_roles_known` and `ck_role_activations_role_known`, and `insider` in the `config_domain` checks (the contract value lands with AN-021). `insider_case_subjects` (the pseudonym and the subject: forced row level security, no grant to `app_rw` or `readonly`) is reached only through the `SECURITY DEFINER` functions `insider_subject_assign`, `insider_subject_pseudonym`, `insider_subject_reveal` (the identity only for the session's person named in an approved, unexpired reveal with two approvals by distinct people, neither the requester nor a reader, no rejection), `insider_subject_match` (in the trigger's entities or not, earlier cases by keyed hash; never who) and `insider_subject_forget` (refused while a hold holds the case). `insider_reveals` (forced RLS following the case; only forward, never deleted). `legal_holds` (`LH-<n>`), `legal_hold_objects`, `legal_hold_tasks`, `legal_hold_releases`: append-only, the release never by its requester or the orderer, and `legal_hold_active(kind, id)` for every delete path (AN-024 wires them; `bronze_purge` is unchanged). Test: `tests/test_insider_schema.py` |
| `0053` | AN-024 (ADR 0029 IR7; `down_revision` set at merge): `legal_hold_snapshots` (a held ticket's context sections as at the order; append-only, no grant to `app_rw` or `readonly`), `legal_hold_take(hold)` (`SECURITY DEFINER`: the held signals' and context sections' Bronze rows as `bronze_row` objects, copied into `bronze_evidence` at once, and the snapshots; refuses an unknown or released hold), `bronze_purge` keeps held rows as evidence and its canary delete skips them, `ck_legal_hold_objects_uuid_ids`, and the `BEFORE DELETE` guards `legal_hold_guard_<table>` on `tickets`, `comment_attachments`, `signals`, `bronze_evidence`, `action_runs`, `context_sections` and `activity_entries` (every login, cascades included). The downgrade restores 0027's `bronze_purge` and refuses over held evidence. Test: `tests/test_legal_hold_checks_schema.py` |
| `0056` | AN-022 (ADR 0029 IR1, IR2, IR6, IRG6; `down_revision` set at merge): `insider_cases` (the trigger as recorded, a ticket trigger as a link, the legal entity, the opening, the review date, the outcome, the `insider` version's hash, `deleted_at`), `insider_collections` and `insider_extensions` (decided once, never by the requester). Forced row level security following the case, no grant to `readonly`, never deleted; the trigger never changes, an outcome is recorded once, the retention's deletion erases only the texts of a case with its outcome. `insider_case_forget_evidence(case)` (`SECURITY DEFINER`): the case's `bronze_evidence` copies, refused while a hold holds it or before its outcome. Test: `tests/test_insider_records_schema.py` |
| `0048` | AN-010 (ADR 0028 PD1, PD3, PD7; `0047` is reserved for GP-020, `down_revision` set at merge): the ticket type `data_breach` and its closed state in `ticket_closed_state()`, `ck_tickets_breach_discovered` (a breach always has its own `discovered_at`), the topic `data_protection`, the approval subjects `breach_assessment`, `breach_draft`, `breach_notice`, and `ticket_discovered_corrections`: append-only, forced row level security following the ticket, `SELECT`/`INSERT` for `app_rw`; the trigger `tickets_breach_discovered_correction` refuses to move a breach's `discovered_at` unless the same transaction recorded exactly that correction with its reason. The `config_domain` checks of `config_versions`, `config_activations` and `config_loads` accept `privacy` already (ADR 0028 PD6): the contract value `ConfigDomainId.PRIVACY` lands with AN-012's `PrivacySpec`, which then needs no migration; until then no code writes it. Test: `tests/test_data_breach_schema.py` |
| `0063` | AN-063 (ADR 0020 U4, ADR 0029 IR5, IR7): `ck_assignment_groups_topic` gains `hr_legal`, the topic of HR Employee Relations and Legal (`hr-er`, `legal`; set explicitly, the default per capability is unchanged). Nothing is written: the demo seed names the topic. The downgrade refuses while a team has `hr_legal`; it never moves a team silently. Tests: `tests/test_hr_legal_topic_schema.py`, `tests/seed_demo/test_team_topics.py` |
| `0010` | `vibesoar_owner` owns everything; FORCE row-level security on the classified tables; ticket-scoped RLS on `action_runs`, `access_sessions` and `outbox`, system scope for ticket-less events (VS-011 review M6) |
| `0009` | `access_sessions.review_required`, `reviewed_by` (≠ requester), `reviewed_at`, `created_at` (VS-026 review) |
| `0008` | `tickets.created_by` (VS-011 review) |
| `0007` | `app_rw` loses UPDATE/DELETE on `outbox` except `activity_processed_at` (VS-012 review) |
| `0006` | `activity_entry_versions`, append-only and under RLS, plus `activity_entries.version` (VS-014 review) |
| `0005` | Trigger: lowering a ticket's classification needs `vibesoar.reclassify_approved = 'on'` (VS-011 review) |
| `0004` | Row-level security enabled on `tickets` and `activity_entries`, with `ticket_grants` policies (VS-011) |

Migrations after `0010` run under `SET LOCAL ROLE vibesoar_owner` (`migrations/env.py`), so the objects they create belong to the owner role and get the default grants for `app_rw` and `readonly`. The migration login must be a member of `vibesoar_owner`; `0010` grants it to the login that applies it.

Roles and role memberships are cluster-wide, while each upgrade is one transaction. Parallel migrations of several databases on one server (the test workers' scratch databases on a new server) therefore meet a role another upgrade created and has not committed yet: `0002` (`create_role_once`) and `0010` (`owner_role_for_current_user`) wait for it and tolerate the `unique_violation` or `duplicate_object`, and `vs-db login-roles` retries such a role once (AN-130). The `IF NOT EXISTS` checks stay, so a login without `CREATEROLE` migrates when the roles exist. A PostgreSQL advisory lock would not help here: advisory locks are per database. Test: `tests/test_role_race.py`.

Write new migrations by hand or run `alembic revision --autogenerate` through `vibesoar_db.migrate.alembic_config()`, then review the result. Autogenerate repeats enum CHECK constraints, and those must be removed. A test fails if the models and the migrated schema differ.

## Security in the database

| Role | May | May not |
|---|---|---|
| `app_rw` | read and write the business tables and sequences | write `audit_log` or `alembic_version` |
| `audit_append` | `INSERT` and `SELECT` on `audit_log`, read `outbox`, set `outbox.audit_processed_at` | anything else |
| `readonly` | `SELECT` on all tables (nothing visible in the three ticket-scoped tables) | read `secrets_ref`, or write anything |
| `vibesoar_owner` | own every table, view, sequence, function and type in `public` | log in; it is filtered by forced RLS like everybody |

- The roles are `NOLOGIN` groups. A deployment grants them to its own login users (`vs-db login-roles` creates `vibesoar_app`, `vibesoar_worker` and `vibesoar_audit`, and registers `vibesoar_worker`, the worker's login, as the outbox's only system writer, FT-081; the API's `vibesoar_app` stays unregistered); see the runbook, section 6. Backups use a separate `BYPASSRLS` login, `vibesoar_backup` (runbook, section 7).
- `audit_log` rejects `UPDATE`, `DELETE` and `TRUNCATE` for every role, including the owner (NFR-06). `seq` has no default, because the audit writer (VS-012) assigns it without gaps.
- `approvals` and `action_runs` reject an approver who is also the requester (NFR-05).
- `tickets`, `activity_entries` and `activity_entry_versions` have policies that compare `classification_rank(classification)` with the setting `vibesoar.max_classification`; a row is visible when either its classification or a `vibesoar.ticket_grants` entry allows it (NFR-07). Since `0010` RLS is forced, so the owner is filtered too.
- `action_runs` and `access_sessions` (policies `TO app_rw` only) are visible and writable when their ticket is. `outbox`: `app_rw` appends under the check of migration 0040 (below), reads and marks those of visible tickets, and events without a ticket only when `vibesoar.system_scope = 'on'`; `audit_append` reads and marks all. `OutboxEvent` inserts therefore never use `RETURNING`.
- `vibesoar_db.outbox` is the outbox writer's side of the append check (0040, FT-080): `ACTOR_SETTING` and `declare_actor` (the person a transaction acts for, set with the person's scope), `SYSTEM_EVENT_TYPES` and `SYSTEM_EVENT_PREFIXES` (`is_system_kind`, kept equal to the migration by `tests/test_outbox_append_schema.py`), and `register_system_login(conn, login)` (run as the owner; the first registration binds the system kinds to the registered logins). Its docstring lists every writer and the settings it appends with. A request keeps its person scope (clearance, grants, the declared actor, system scope off) over its own `commit()` and `rollback()` (`vibesoar_db.rls.keep_scope`, re-applied at the start of every later top-level transaction of the session), so an audited refusal after a rollback, or work after a route's early commit, appends and reads as the same person. Keeping is the request path's explicit opt-in (`apply_row_security(..., keep=True)`, made by `get_authorized_session` and the request paths that scope the session themselves), never a side effect of scoping, and it ends with the request (`vibesoar_db.rls.end_kept_scope`, called by `kernel.db.get_session` and `get_authorized_session` on success and on error): a session used after its request, or scoped outside one, starts its next transaction unscoped. With the shared login the ticket and actor checks guard against mistakes, not code execution in the API (`docs/threat-model.md`, F-OUTBOX-APPEND, LT-C5).
- `vibesoar_db.rls` holds the system scope for KNOTS' own writers: `apply_system_scope`, `system_sessions(engine)` (every transaction scoped, used by the worker) and `as_system_writer(session)` for seeds. A cid-cleared person never gets system scope.
- `entities`, `entity_aliases` and `audit_log` have no RLS (residual risk, `docs/threat-model.md`, F-RLS-REST).
- `vibesoar_db.dbrole` and `vibesoar_db.rolecheck`: the login role check every service runs at startup (no superuser, `BYPASSRLS`, owner, ...; see `apps/api/src/vibesoar_api/security/README.md`).
- `secrets_ref` stores a provider and a reference path only, never a secret value (NFR-08).
- `notifications` stores references only, never ticket content (NFR-07).

## KNOTS tables (migration 0011)

**Work item fields.** `updated_at` is set by the trigger `tickets_track_changes` on every real change, unless the writer sets it itself (API clocks). `closed_at` is maintained by the same trigger from `ticket_closed_state(type, state)`, a copy of the workflows' `closedStates` (a test compares both): set on entering a closed state (to the update time, or the writer's value), kept while closed, cleared on reopening. So `status=closed` is `closed_at IS NOT NULL`. Keyset pagination uses the indexes `(created_at, id)`, `(updated_at, id)`, `(due_at, id)`, `(state, id)` and `(priority_rank(priority), id)` (critical = 4 ... low = 1); `q` uses a trigram index on `title`. `requested_for_id` is the person a portal request is for; `outcome_text` and `report_outcome` (security reports only) are what the requester reads.

**Involvement** (`involved=me`): requester, creator and `requested_for_id` on `tickets`, assignee, `approvals.approver_id` and `approvals.assigned_to`, `ticket_watchers`, and mentions (`notifications` of kind `mention`, indexed by user, kind and ticket).

**Approvals routed to people.** `approvals.assigned_to` names the person a step is assigned to (line manager, service owner). It is never the requester, and only that person decides the step (CHECKs `assigned_four_eyes`, `decided_by_assignee`). `users.manager_id` is the line manager from the directory.

**Row level security.** Every table below that hangs off a ticket is forced, with policies `TO app_rw` only, like `action_runs`; the owner and `readonly` see nothing in them.

| Table | Visible to `app_rw` when |
|---|---|
| `ticket_watchers`, `ticket_services`, `finding_details`, `exception_details`, `advisory_applicability` | its ticket is visible (and writable only then) |
| `automation_runs` | its ticket is visible, or it has no ticket (rule id, signal id and status only), or system scope |
| `signals` | system scope; otherwise its classification is within `vibesoar.max_classification` **and** its ticket is visible, or, for an unlinked signal, `vibesoar.unlinked_signals = 'on'` |

`vibesoar.unlinked_signals` is a separate, transaction-local setting (`vibesoar_db.rls.allow_unlinked_signals`): the API sets it only for people the policy allows to triage unlinked signals (`vibesoar_policy.may_read_unlinked_signals`: analysts, incident responders, SOC leads), never for `platform_admin` and never as system scope. A ticket grant does not lift a signal's own classification.

**Counts without rows.** `signal_stats(from, to, bucket, source)` (`bucket` `hour` or `day`, at most 32 days, UTC buckets) returns per source and bucket the counts received, new, correlated, suppressed, false positive, rejected and duplicates, the median lag and the last receipt. It is `SECURITY DEFINER` and owned by `vibesoar_owner`; it switches `vibesoar.signal_stats` on around its one query and off again, and only that setting opens the policy `signals_stats`, which binds the owner alone (setting it as `app_rw` does nothing, tested). Only `app_rw` may execute it; the API checks `source_stats.read` first. `topology_counts(since)` (0018) works the same way for the topology page: `SECURITY DEFINER`, owned by `vibesoar_owner`, `SET search_path = public, pg_temp`, `EXECUTE` for `app_rw` only, its own setting `vibesoar.topology_counts` opening owner-only policies on `tickets`, `ticket_tags`, `action_runs` and `automation_runs` for its one query; it returns counts per type, action, connector and status, never a row, and excludes work items tagged `testing` and what ran on them (`test_topology_counts.py`). The API checks `flow.read` and `canary.read` first. Rejected and duplicate items are counted in `signal_intake_counters` (per source and UTC hour), because malformed items are never stored.

**No row level security, by decision.** `services` and `service_instances` are a copy of the CMDB (ADR 0013: KNOTS does not own the inventory; like `entities`, residual risk in `docs/threat-model.md`); `data_classification` is the classification of the data the service handles, not of the row. `flows`, `flow_versions`, `flow_runs`, `automation_rules` and `signal_intake_counters` hold platform metadata and counts, no business data. `shift_handovers` has no classification of its own; the API filters by team (policy `shift_handover.read`) and drops open items the reader cannot see.

**Four-eyes and integrity in the database.**

- `flow_versions`: the promoter is never the commit author (`promoter_not_author`); `tested`, `in_test` and `in_prod` need a passing report with tests run, none failed and 100 % coverage (`sufficient_test`); environment follows status; at most one version in TEST and one in PROD per flow.
- `automation_rules`: a rule whose `max_risk_class` is medium or higher requires approval, and such a rule is enabled only after a request by someone other than the enabler (`enable_four_eyes`).
- `shift_handovers`: never acknowledged by its author.
- `exception_details`: expiry at most 12 months after approval (or the request), reminder exactly 30 days before, never covering itself.
- `app_rw` may not delete `flow_versions`, `flow_runs`, `automation_runs` or `shift_handovers`, and may update only their mutable columns (a version's commit, hashes and author stay as registered; a handover only gets its acknowledgement).

## Seed scenarios

A scenario is a subpackage of `vibesoar_db.seed` with a `seed(session)` function. It runs in one transaction and must be idempotent; insert with `ON CONFLICT DO NOTHING` or upsert. It writes inside `with as_system_writer(session):` (`app_rw` in system scope), because forced RLS gives the owner no rows in the ticket-scoped tables.

- `demo`: Example Privatbank AG (VS-041), see `seed/demo/README.md`. KN-003 added the KNOTS login users (SOC leads `pfrei` and `kzimmermann`, `admin2`, the employees `jmeier`, `tmeyer`, `droth`, `nammann`) and the line manager of `jmeier` and `tmeyer`; the rest of the KNOTS demo data is KN-030's.
- `smoke`: one user, group, SLA policy and ticket, for tests.

## Value-free logs (AN-080)

`vibesoar_db.logs` is the one log setup of the API, the worker and the outbox consumers
(it lives here because they all depend on this package). `configure_process_logging()`,
called first in each `python -m` entry point, puts one handler on the root logger
(stdout) whose `ValueFreeFormatter` writes every record as one JSON line in AN-069's
shape: `timestamp`, `level`, `logger`, `event`, `at` (`module:line` of the call), and
for an error `error`, `chain` (qualified classes of the error, its causes, contexts and
group members), `frames` (`module:line` per frame), `sqlstate` (five characters) and
`reason` (a code). It routes structlog through the same handler, captures Python
warnings, logs uncaught errors of the process and of threads (`uncaught error`), and turns
off logging's own error report (which prints a record's arguments). A line never carries
a message's arguments, an exception's text, a traceback, a stack or locals.

### What still reaches the log

| Logger | Shows | Withholds |
|---|---|---|
| ours (`vibesoar*`, structlog and stdlib) | the event and the fields our code passes (ids, counts, codes, class names); an exception as `error`, `chain`, `frames`, `sqlstate`, `reason` | the exception's text and traceback; a field of an unknown type is its type name, an exception field its class |
| `uvicorn.error` | its fixed templates (`Started server process [%d]`, `Application startup failed. Exiting.`, ...) without arguments | the arguments; the startup traceback text (any message not in the list is `withheld`) |
| `sqlalchemy.pool` (WARNING and up) | `Exception during reset or similar`, `Exception closing connection %r`, `Exception terminating connection %r`, with the class chain | the connection's repr, the driver's text |
| `sqlalchemy.engine` and the rest of `sqlalchemy` | WARNING and up, as `withheld` with the class chain | the statements (INFO is off) |
| `psycopg.pool` (WARNING and up) | `error connecting in %r: %s` and its other fixed templates, with the class and the reason code of the error | the pool name, the host, the port, the driver's text |
| `procrastinate` | the action (`start_job`, `job_error`, ...), `job_id`, `task` | the call string (the task's arguments), the result, the lock, the queues |
| `asyncio` (WARNING and up) | `withheld` with the class chain; in the API and the worker the loop's own handler logs `background task failed` with `kind` (`task`, `callback`) | the task's repr, the callback's arguments, the text |
| `httpx`, `httpcore` | WARNING and up, as `withheld` | every request's URL (INFO is off) |
| `py.warnings` and every other library logger | `withheld`, the level, the logger, `at`, the class chain | the message |

### Reason codes

`reason_code(error)` names why something failed, never with free text: a class registered
by the process (`register_reasons`: the API's and the worker's `ContentUnavailableError`,
the worker's `ConfigUnavailableError`: `config_unavailable`), an enum `reason` or `code` of
the error (`DatabaseUrlError`: `database_url_scheme`, `_host`, `_port`, `_database`,
`_malformed`), else the database's answer: SQLSTATE `28P01`/`28000`
`database_authentication_failed`, `3D000` `database_missing`, class `08` and `57P01`-`57P03`
`database_unreachable`. A failed connection carries no SQLSTATE; its text is read in the
process to pick `database_unreachable`, `database_authentication_failed`,
`database_missing` or `database_connection_failed`, and is never logged. The role probe
(`vibesoar_db.dbrole`, AN-084) adds two codes of its own, as an enum `reason` of its
errors: `database_timeout` (`RoleCheckTimeoutError`: the check outran its timeout; a bare
`TimeoutError` elsewhere keeps no code) and `database_role_missing` (`RoleNotFoundError`:
the login has no row in `pg_roles`). Its line carries `error`, `reason` and `sqlstate`.

### The database URL

`DbSettings.database_url` (and the worker's `Settings.database_url`) is a `DatabaseUrl`:
checked when the settings load. A URL that is not `postgresql`, `postgresql+psycopg` or
`postgres`, has no host (or `host` query parameter), a non-numeric or out-of-range port,
or no database name is refused with `DatabaseUrlError`, which names the setting and the
part only. It is not a `ValueError`, so pydantic does not wrap it with the input, and it
carries no exception context.

### The commands and the reload child (AN-084)

`vs-signals` and `vs-inventory` enter through `vibesoar_worker.commands`, which imports
nothing of the worker: it sets up the logs on stderr first, then imports the feature's
`__main__` (importing a feature package loads the worker's settings, so a mistyped URL is
refused only after the setup, as one `uncaught error` line naming `database_url_host`).
stdout stays the command's own output, counts only. Each command checks the URL with
`DbSettings` and opens its engine with it. A database that refuses `vs-signals` is named
by its reason code (`uncaught error`); `vs-inventory` reports `degraded` and its service's
`inventory.sync_*` line names the error by class only. `python -m vibesoar_worker.signals` and `python -m vibesoar_worker.inventory` set
up the same logs, after the package import. Uvicorn's reload child (`make dev`) builds the
API with `vibesoar_api.reload:app`, which sets up the logs in the child first.

## Quiet deferrals (`vibesoar_db.queueing`, AN-089)

The one statement both apps defer a job with when it has a queueing lock. In one statement it asks whether a job with the lock waits (`queueing_lock = :queueing_lock AND status = 'todo'`, exactly what procrastinate's unique index `procrastinate_jobs_queueing_lock_idx_v1` refuses), and calls `procrastinate_defer_jobs_v1` only when none waits. A deferral while a job waits therefore inserts nothing, and PostgreSQL logs no `ERROR: duplicate key value` line for it. Before AN-089 the API's firewall assessment and import selection logged one on every change edit or import while a job waited, and the identity decisions logged one during bursts of requests.

- `defer_unless_queued(session, *, queue, task_name, priority, queueing_lock, args, lock=None)` queues in the caller's transaction, inside a savepoint. A lost race (two deferrers that both find no waiting job) is still refused by the index, once, and caught there, so the caller's transaction goes on and exactly one job waits. It returns `None`, as the eight API deferrals did before.
- `priority` has no default (AN-101): action runs pass `ACTION_RUN_PRIORITY`, the jobs a person waits for `PERSON_WAITS_PRIORITY` (both `vibesoar_api.kernel.queue`), the reported-mail intake and the worker's CTI triggers `BACKGROUND_PRIORITY` (0).
- The lock is a `str`: `queueing_lock = NULL` is never true, so a job without a lock does not belong here.
- The callers: `kernel/queue.py` (action runs), `firewall/assessment.py`, `identity/decisions.py`, `flows/service.py`, `notebooks/sync.py`, `activity/attachments.py`, `connector_content/lifecycle.py` and `signals/intake.py` in the API, and `vibesoar_worker.queueing` (its README), which renders the same text for procrastinate's psycopg connector (`psycopg_form()`).

The meters are in `apps/api/tests/kernel/test_quiet_deferrals.py`. A refusal inside a savepoint is not a rolled-back transaction, so `pg_stat_database.xact_rollback` cannot see it. The tests therefore also count the driver's `handle_error` events and the server's `pg_stat_user_tables.n_tup_ins` of `procrastinate_jobs`, which counts a refused insert. A control with the statement from before AN-089 reads +1 on both.

## Tests

The tests create a fresh database `vibesoar_test_<random>` on the server from `VIBESOAR_TEST_DATABASE_URL` (or `VIBESOAR_DATABASE_URL`), migrate it and drop it afterwards. Without a server they are skipped, except in CI, where `VIBESOAR_REQUIRE_DB=1` makes them fail instead.
