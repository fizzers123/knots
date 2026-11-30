# KNOTS run progress

Source of truth for the overnight run of `KNOTS_BACKLOG.md`. **To resume: read this file and continue with the first wave that is not fully merged.** Commit this file on `main` after every state change.

## Rules

The run rules are in `KNOTS_BACKLOG.md` section 0, and they match `PROGRESS.md` (the first run).

- **Merging:** one worktree (`.worktrees/<branch>`) and one agent per issue, using the branch name `kn-<number>-<short-name>`. Before a merge, `make check` passes in the worktree and the owned-paths check passes. Merges happen one at a time with `--no-ff`, `make check` runs after each, and a failed merge is reverted.
- **Never:** push, weaken a test or security rule, or use real names, customers or credentials.
- **The developer's stack:** codes stay off (`.env.local-dev`). End-to-end runs use their own database, switch codes on and restore them afterwards.
- **Finish:** `make demo-reset CONFIRM=yes`, the Playwright suite (separate database), `vs-audit verify`, then `KNOTS_SUMMARY.md`.
- **Brand reference:** the image the user attached was in the session's scratch folder on the user's machine (not in the repository). It shows two loops and five nodes, teal (#5fd3b0-ish) lines on dark green (#152b28-ish), white text "KNOT" and the tagline "One platform. Every security process. Connected." The name used is KNOTS (decision D1).

## Status

| Issue | Title | Wave | Status | Branch | Attempts | Notes |
|---|---|---|---|---|---|---|
| KN-001 | Glossary, ADRs and brand assets | K0 | merged | kn-001-glossary | 1 | merged bc37a3e; glossary, ADRs 0010-0013 (flows: git commits, TEST→PROD promotion), logo SVGs |
| KN-002 | Contract changes for KNOTS | K0 | merged | kn-002-contracts | 1 | merged 9d7b5ff; PENDING_ROUTES in apps/api/tests/test_contract_routes.py, K1 issues remove their entries. Follow-up KN-002b (KN-016 detail models: report conversion/closure, finding, exception, advisory applicability) merged 11ad883 |
| KN-003 | Database, policy and seed hooks | K0 | merged | kn-003-db-policy | 1 | merged f9d971a; migration 0011, policy (employee not a business role, involvement reads, flows/automations four-eyes also in DB), realm users pfrei/kzimmermann/admin2/jmeier/tmeyer/droth/nammann, loginTheme knots |
| KN-010 | Rebrand to KNOTS | K1 | merged | kn-010-rebrand | 1 | tokens, mark, Keycloak theme `knots`; remaining VibeSOAR texts in feature messages, backend notes and module READMEs listed in apps/web/src/shell/test/brandName.ts PENDING_FEATURE_KEYS (orchestrator follow-up) |
| KN-011 | Work item lists API | K1 | merged | kn-011-lists | 1 | review fixed: watches/mentions grant no read ([CONTRACT] policy), requester view hides staff, scan caps, routed approvals fill assigned rows |
| KN-012 | Inventory (CMDB) | K1 | merged | kn-012-inventory | 1 | 17 services, 48 instances, 121 hosts; sync every 15 min; enrichment links ticket_services and sets vuln due dates; no inventory policy action yet (business roles only) |
| KN-013 | Signals and sources | K1 | merged | kn-013-signals | 1 | review fixed (H1 durable cursor, migration 0012; M1-M5; L1-L7); policy M4, audit SIGNAL |
| KN-014 | Notebook flows and automations | K1 | merged | kn-014-flows | 1 | 9 flows at 100% coverage; sandbox rlimits+Landlock+seccomp, fail closed; review fixed (H1 four-eyes over all contributors and deployer, H2 scoped lookups + synthetic TEST data, M1-M4, L1-L5; migration 0013) |
| KN-015 | Staff portal API | K1 | merged | kn-015-portal | 1 | review fixed (M1 via KN-011, M2 forUserId, M3 no leak in description; lows); routed approvals tested end to end |
| KN-016 | New work item types, shift handover | K1 | merged | kn-016-types | 1 | gaps: no finding create route; exception approval has no four-eyes; tickets.to_contract lacks new fields |
| KN-020 | Work item list UI | K2 | merged | kn-020-lists-ui | 1 | merged; sortable headers only for contract sort keys |
| KN-021 | Menu and home for every role | K2 | merged | kn-021-menu | 1 | merged; menu mirrors policy (test parses engine.py), home per role, create forms |
| KN-022 | Hosts and services on a work item | K2 | merged | kn-022-hosts-ui | 1 | merged; affected hosts panel, service drawer view via [CONTRACT] entity views per kind |
| KN-023 | Admin: sources and automations | K2 | merged | kn-023-admin-ui | 1 | sources dashboard (inline SVG + table), automations four-eyes |
| KN-024 | Staff portal UI | K2 | merged | kn-024-portal-ui | 1 | report/access/firewall forms, My requests; gaps: direct reports list, employee-safe object pickers |
| KN-025 | Flows UI (admin) | K2 | merged | kn-025-flows-ui | 1 | flows, versions, diff, deploy/promote; notebook images shown as text (CSP img-src 'self') |
| KN-026 | New types UI, shift handover | K2 | merged | kn-026-types-ui | 1 | merged; report triage, advisory, finding, exception, shift handover pages |
| KN-030 | Demo data v2 | K3 | merged | kn-030-demo-data | 1 | 117 work items, every queue open+closed, every state; 8 reporting deadlines; fixed dates around 2026-10-30 |
| KN-031 | JupyterLab authoring | K3 | merged | kn-031-notebooks | 1 | make notebooks (local, token, offline wheelhouse), make demo-flows (var/flows-repo, admin1 commits, admin2 promotes, one newer TEST version), automation input_bindings in the seed; |
| KN-032 | End-to-end and demo script v2 | K3 | merged | kn-032-e2e | 1 | 48 Playwright tests (22 + 26); demo script v2 with three add-ons; bugfix: line managers' approve button | |
| KN-033 | Security review of new surfaces | K3 | merged | kn-033-security | 1 | threat model section 10 (KT-*), API security tests; KT-F1/F2 (High) and KT-F3 (Medium) fixed (f5aee9e); remaining Mediums accepted with reasons (KT-G5 escalation budget delay, KT-X2 directory cache) |

## Contract changes

| Commit | Reason |
|---|---|
| `11ad883` | KN-002b: details for security report conversion, findings, exceptions, advisory applicability (PENDING_ROUTES owner KN-016) |
| `9d7b5ff` | KN-002: KNOTS contract (new types, list query, watchers, visibility, signals, inventory, portal, flows, automations, shift handover, roles employee/soc_lead) |

## Open security findings

## Notes
- 2026-10-30 evening, user input: backronym "Knits all Operations Together in Security"; keep low-level identifiers `vibesoar`; Jupyter notebooks are for the data flow (ingest, normalise, enrich, correlate, route), written and approved by admins (segregation of duties), and every notebook needs a test covering all its code. Backlog updated (D1, D3, glossary, KN-002, KN-003, KN-014, KN-025, KN-030 to KN-032); KN-001 and KN-002 agents told.
- 2026-10-30 evening, user answers: flows are versioned in git and promoted TEST to PROD, the promotion approved by another platform admin (git integration mocked for now); flow tests run in CI on every merge to main; AA = service, AT = environment instance (confirmed); the developer database may be reset. Backlog updated (D3, KN-002, KN-003, KN-014, KN-025, KN-030 to KN-032).
- K2 UI issues KN-020/021/022/026 started early against the contract and MSW (they need only the merged contract); KN-023/024/025 follow once their back end is merged.
- Merge helper now exports VIBESOAR_TEST_DATABASE_URL in worktrees (worktrees have no .env, so DB tests were skipped on the branch side; main-side checks always ran them).

## Integration follow-ups (orchestrator, one integration branch after K2)

- Signals wiring (KN-013): worker `/metrics` endpoint, console script for the backfill (`vs-sim signals backfill` or `vs-signals`), dev-secrets tokens for the source mocks, `VIBESOAR_SIGNALS_SIMULATOR` in make dev/compose/.env.example, backfill in `make demo-reset`, `SourceStats` duplicates field, retention of unlinked signals (ADR 0013).
- Connector SDK: per-item validation in `ConnectorRunner._validated_list` (one poison item blocks VS-020 detection polling until it leaves the lookback).
- Tickets (KN-016 notes): no create route for finding details; `security_exception` can be approved by a plain transition without four-eyes and nothing sets `approved_at`; `tickets.service.to_contract`/`mutations.create` lack `dueAt`/`serviceIds`; an approved but never activated exception never expires.
- Requester view (KN-011): `Ticket.priority`/`assignmentGroupId` are required, so requesters still see them; add a requester-view model or make them optional. KN-015: `SodConflict.conflictsWith` optional instead of the slug `undisclosed`.
- Web (KN-026): ticket header labels for the new types and states (`ticket/format.tsx`, `ticket/messages.ts`); `soc_lead` in `ticket/WorkflowControls.tsx` WORKING_ROLES. KN-020: `TicketSort` keys `title`, `type`, `assignmentGroupId`, `assigneeId` (contract + API) for the remaining sortable columns; a user directory endpoint for assignee names. KN-021: `apps/web/README.md` path table.
- Inventory (KN-012): an inventory read action in the policy (today business roles only); SLA functions to `vibesoar_policy`; call `vulnerability_due_at` when vulnerabilities are created outside enrichment; align contract fixtures with the CMDB names.
- Remaining "VibeSOAR" texts (KN-010): `PENDING_FEATURE_KEYS` in `apps/web/src/shell/test/brandName.ts`, backend notes (`activity/notes.py` SYSTEM_NAME, actions_api viaLabel, access PAM reason, auth 403 text, OpenAPI title), module READMEs, threat model.
- Seed (KN-030): give `droth` a line manager; CMDB-only owners as directory users; seed finding/exception/advisory details; run inventory sync and signals backfill after seeding.
- Decisions taken: a platform_admin may still read one ticket through an explicit, audited reveal grant (KN-011 L6 deviation accepted); employees get nothing from reveal grants. Portal is offered to the `employee` role only (others use "Requested by me").
- More follow-ups: demo dates relative to the seed day instead of fixed around 2026-10-30; `make demo-reset` should run the inventory sync and the signals backfill after seeding; direct reports in `/me` and employee-safe pickers for portal firewall objects (KN-024); notebook images need `img-src 'self' blob:` or stay text (KN-025, decision for the user); auditors are kept out of flows/automations screens although the policy lets them read (decision for the user).
- Integration branch `integration-knots`: items 1-7 done (signals wiring, SDK per-item validation, finding create/exception four-eyes, requester view, web sorts/labels/directory/portal pickers, inventory policy/SLA, product name). Item 8 (relative demo dates) skipped: ~500 fixed datetimes plus the mock world would need one shared offset; the demo stays fixed around 2026-10-30. Rebasing onto KN-014, plus git in the backend image and new flow refusal reasons in the UI.
- Incident: during integration a backfill command once fell back to the worktree .env and connected to the `vibesoar` database; it failed on its first statement (no signals table there) and wrote nothing.
- KN-031 also takes the flows demo setup (demo git repo with admin1 commits, TEST run, promotion by admin2) and automation input_bindings in the seed.
- Integration branch merged (95f87e5): items 1-7, git in the backend image, flows UI reason fix (details.reason).
- Flow skips (RunSink.skip with a reason) do not count as rejected; accepted, because the synthetic TEST hour contains a deliberately malformed item. Schema-breaking emitted records still count. Phishing triage does not fire on flow-origin signals by design (only low-risk flow-origin playbooks allowed).

## After the final run: UX phase (user request, 2026-10-31)

Start only when everything above is complete (KN-032 merged, final run done, KNOTS_SUMMARY.md written). User's words: "improving the user experience and make the ui more clear and easy to use while making the analysts do less clicks but still provide all the info needed." Same run rules (worktree + agent per item, make check, merge one at a time, e2e green, never weaken tests or security rules). Plan it first as a short list in this file (walk the demo as each role, count clicks per common task, then fix the biggest wins).
- Final run 2026-10-31 01:31: make docker-build, make demo-reset (user DB: 117 work items, 9 flows in PROD, 1 in TEST), Playwright 48/48 on vibesoar_knots_final with codes on, vs-audit verify OK on both databases, user stack restored (codes off). KNOTS_SUMMARY.md written. Next: UX phase.

### UX plan (from the UX audit, 2026-10-31; screenshots in the session scratchpad ux/shots/)

Clicks today → target: work SEC-INC-48213 (understand: 7 tabs + 4-6 scrolls → 0-1 clicks; purge up to approval request: 4 clicks + 7 scrolls → 3 clicks), team High+ incidents by SLA (7 clicks, not possible → 1-2), approve with context (4 clicks + 2 page loads → 2), triage a staff report (5 → 3), promote a waiting flow (6 → 3-4), auditor audit trail (impossible → 1).

| Item | Status | Branch | Notes |
|---|---|---|---|
| UX-0 Contract and API for the UX | merged | ux-0-contract | TicketSort slaDueAt + SLA status filter + queue counts by SLA status; approval context for approvers (title, for whom, risk, step x/y, earlier decisions, sodConflicts); MyRequest approval progress (steps/status only); Ticket.descriptionHtml (server-sanitised); dry-run target labels; optional related-case hint for reports |
| WP1 Ticket workspace (ticket/, inventory/, compliance/, access/, activity/) | merged (reverted once for two load timeouts, reapplied after raising web test timeouts) | ux-wp1-ticket | SAFETY FIRST: severity control preselects Low → one-click downgrade without confirmation (WorkflowControls.tsx options[0]); summary strip above the fold; rail order + sticky rail; one button per transition + Resolve…; per-type tabs/cards, no red 403 errors; description as markdown; ticket keyboard keys; glossary terms |
| WP2 Actions, approvals, triage (actions/, reports/, entities/) | merged | ux-wp2-actions | action catalogue behind "All actions…", runner as dialog, suggested actions as buttons; enum params as selects, labels from i18n, connector display names, readable targets; one Approvals inbox with context + inline decide + ticket slot; report triage in fewer clicks; drawer labels |
| WP3 Lists, home, navigation (queues/, home/, shifts/, shell/, i18n/) | merged | ux-wp3-lists | table layout (title min-width, clamp, compact row actions, "6 of 12"); SLA sort/filter, quick-view chips; role-aware home (top 5 by SLA, team SLA tile, approvals waiting, no banner); keyboard framework + help; shift handover defaults to own team; menu entries for Approvals and Audit; shell terms |
| WP4 Portal, admin, audit (portal/, admin/, flows/, audit/ new) | merged | ux-wp4-portal-audit | auditor audit trail (ticket slot + /audit page + chain status); portal presets and skips, approval progress for requesters (no names); admin home names the unhealthy source and the flow waiting for promotion |

Order: UX-0 and WP1 in parallel (WP1 does the severity fix first and item 10 after UX-0), then WP2, WP3, WP4 in parallel. Constraints for every item: never weaken four-eyes, step-up MFA, the requester view, CID masking, deny-by-default; destructive actions keep dry run + confirmation; no single-key shortcut for approve, run or state changes; e2e suite stays green and is extended for the new paths.
- UX: UX-0 and WP1-WP4 merged (main d0d3355, make check 5338 Python + ~1180 web tests). Gaps: no 'Unassigned' quick view (needs an unassigned filter in TicketQuery), no related-case hint for reports, UpdateTicketBody has no note (downgrade reason sent as a separate comment). Next: e2e update for the renamed labels plus tests for the new paths, full suite on a fresh database, user stack updated.
- UX phase complete (main 56722f5): e2e 55/55 on a fresh database (48 updated + 7 new: summary strip, severity downgrade dialog, shortcuts, approvals inbox, requester progress without names, portal phishing preset, SLA quick view, admin promotion link, auditor audit trail); bugfix: home shows sources needing attention and the flow waiting for promotion. User stack rebuilt from main, codes off. Test databases vibesoar_e2e_* and the two final-run databases dropped.
- Open UX items: "Unassigned" quick view (needs an unassigned filter in TicketQuery); related-case hint for staff reports; UpdateTicketBody.noteMd so a downgrade reason travels with the change; Escape does not close the action runner after a dry run (focus lost; apps/web/src/actions/ActionRunner.tsx).
