# LIVE run progress

Plan: [LIVE_BACKLOG.md](LIVE_BACKLOG.md). Same rules as the KNOTS run. Updated by the orchestrator after every merge.

| Issue | Wave | Branch | Status | Notes |
|---|---|---|---|---|
| UI fixes (sign out, Previous/Next, quieter reporting) | pre | `ux-logout-nav-reporting` | merged | done by the orchestrator; e2e 01-demo updated for the collapsed card (verified in LV-030) |
| LV-001 Contracts, DB, policy, ADRs | L0 | `lv-001-contracts` | merged | 8af0fad; 5856 Python tests |
| LV-010 Mock world over HTTP | L1 | `lv-010-mock-world` | merged | f821ee7 (reapplied after a flaky main check; HTTP call timeout in the parametrized suite raised to 2 s, 8272c87) |
| LV-011 Story catalog | L1 | `lv-011-stories` | merged | 65c9eb5; 26 stories |
| LV-012 Scenario tests, shadow runs, promotion gate | L1 | `lv-012-scenarios` | merged | 6b18fa1; 6413 Python tests; PENDING_ROUTES empty |
| LV-013 Canaries, test data, rollback | L1 | `lv-013-canaries` | merged | 805d171 |
| LV-014 Tags API | L1 | `lv-014-tags` | merged | 0ad1176; 5906 Python tests. Follow-ups: italic tag in activity note (activity/notes.py), testing default not applied to listMyRequests / approvals inbox |
| LV-020 Live demo reset | L2 | `lv-020-live-demo` | merged | 14b922f; 6463 Python tests; proof twice on the isolated stack |
| LV-021 UI for tags, content tests and canaries | L2 | `lv-021-content-ui` | merged | 1aa3336; `createdByFlow` contract field still open |
| LV-022 Playwright operators | L2b | `lv-022-operators` | merged | a872293 (reapplied after one flaky main failure; the full suite passed again, 6591). merge.sh now saves failing test names |
| BF flow runner FD leak | fix | `bf-flow-fd-leak` | merged | kernel client never stopped (+13 FDs per run); FD budget guard, metrics; 6472 Python tests |
| Security review of the LIVE surfaces | L3 | (read only) | done | 1 High, 7 Medium, 7 Low (LR-1 … LR-15); findings in the scratchpad `review-live/findings.md`, summary below |
| SF canary integrity (LR-1, 4, 5, 12, 13) | L3 | `sf-canary-integrity` | in progress | owns migration 0015 |
| SF flow gate (LR-2, 3, 7, 8, 15) | L3 | `sf-flow-gate` | in progress | |
| SF world and transport (LR-6, 9, 10, 11, 14) | L3 | `sf-world-transport` | in progress | |
| LV-050 Homelab deployment kit | L2c | `lv-050-homelab` | merged | a90359e; proven behind Caddy/TLS on knots.localhost; **tag `homelab-demo-2026-11-01`** for the first deployment |
| LV-040 Role activation backend | L2c | `lv-040-roles` | merged | 3445865, with LV-041. Review: 0 High; the 3 Medium (RR-1 to RR-3) and RR-4 to RR-8 fixed; RR-9 partly fixed (RA-16 residual) |
| LV-041 Role activation UI | L2c | `lv-041-roles-ui` | merged | 3445865: switcher, banner, operators activate roles, password file for homelab |
| LV-030 End to end, final run, summary | L3 | `lv-030-final` | merged | e2e 60/68 (8 product gaps, see LIVE_SUMMARY.md); reset and demo-play 0 failed; developer stack reset 2026-11-01 12:20 |
| SM-001 KNOTS Simple foundation | S0 | `sm-001-decision-flows` | merged | 3c04c07, plus the spec discovery and test isolation fixes |
| SM-010 KNOTS Simple UEBA | S1 | `sm-010-ueba` | merged | |
| SM-011 KNOTS Simple Firewall Rule Management | S1 | `sm-011-firewall` | merged | |
| SM-012 KNOTS Simple Identity Governance | S1 | `sm-012-identity` | merged | c6747a9; after the review the catalog SoD check stays the floor, and approvals wait for a pending assessment |
| SM-013 KNOTS Simple Detection | S1 | `sm-013-detection` | merged | |
| SM-014 KNOTS Simple Phishing Triage | S1 | `sm-014-phishing` | merged | fb9ebbd |
| SM-020 KNOTS Simple Vulnerability Prioritisation | S2 | `sm-020-vuln` | merged | ef901c4 |
| SM-021 Capabilities page and shared provenance | S2 | `sm-021-capabilities` | merged | 81eae52 |
| BF activity consumer deadlock | fix | `bf-activity-deadlock` | merged | lock order, retries, never exits, restart policies |

## Contract changes

| Commit | Why |
|---|---|
| 3d18a30 | LV-011: demo-stories in PY_MEMBERS |
| 1ccf0b6 | LV-012: knots-sdk declares pyyaml and contracts; flows README |
| e40681b | LV-001 follow-ups: `degraded` in the flows UI, `knots-canary` is never a queue, the seed test counts migration rows |

## Notes

### From LV-001 for the downstream issues
- **Route ids:**
  - LV-012: `listFlowScenarios`, `startFlowScenarioRuns` (202), `listFlowScenarioRuns`, `startFlowShadowRun` (202), `listFlowShadowRuns`, `getFlowPromotionGate`, `listAutomationScenarios`, `startAutomationScenarioRuns`, `listAutomationScenarioRuns`.
  - LV-013: `listCanaryRuns`, `getCanaryOverview`, `rollbackFlow` (`POST /flows/{flowId}/rollback`, body `FlowRollback`, returns `Flow`).
  - LV-014: `listTags`, `createTag`, `updateTag`, `addTicketTag` (`POST /tickets/{id}/tags {tagId}`, returns `Ticket`), `removeTicketTag` (`DELETE /tickets/{id}/tags/{tagId}`).
  - Each issue removes its own ids from `PENDING_ROUTES`.
- **LV-012:**
  - The promote route must call `vibesoar_policy.promotion_allowed` (`can(FLOW_PROMOTE)` alone ignores scenarios and shadow runs).
  - Pass `FlowVersionFacts.content_tests=ContentTestFacts(...)` and `Context(reviewed_shadow_run_ids=...)`.
  - For the gate preview, use `reviewed_shadow_run_ids=None`.
  - A refusal is 409 `conflict` with `details={"reason", "gate": gate.to_contract(...)}`.
  - Starting runs needs `flow.test_run` (any platform admin) or `automation.test_run` (soc_lead).
  - The shadow check is waived for a flow's first promotion.
- **LV-013:**
  - Degraded: `status='degraded'`, `degraded_at`, `degraded_canary_run_id`.
  - Rollback: the degraded version goes to `retired`, the target to `in_prod` with `restored_by`/`restored_at`. Use `rollback_allowed` and `previous_prod_version`, and audit `flow.rolled_back`. Rollback only away from a `degraded` version.
  - The worker (`flows/store.py`, `status == IN_PROD`) and the API's `prod_version` and enable check (`flows/service.py`) must use `IN_PROD_STATUSES`.
  - Use the predicates in `vibesoar_policy.testing`. Set `Signal.testing` only via `signal_is_testing(entity_refs)`, and gate correlation with `may_correlate`.
- **LV-014:**
  - Lists, queues, queue counts and search apply `TicketQuery.excluded_tags` as "none of"; `tag` is "any of" (`matches_tag_filter`).
  - Use `ticket_tag_change(...)`: `SYSTEM_TAG` maps to 403 `system_tag`, `TAG_UNKNOWN`/`TAG_INACTIVE` to 422. Use `may_manage_tag`/`may_read_tags`.
  - The database enforces it too: system tags only in system scope.
- **LV-020:**
  - After the history, run `session.execute(START_TICKET_NUMBERS_AT, {"next": 48213})` as the owner; it replaces `_advance_ticket_numbers`.
  - `test_idempotent.py` has `MIGRATION_ROWS`.
- **LV-021:**
  - `PromotionGate.checks` has 5 checks in order, with evidence.
  - `Flow.rollbackVersion` / `CanaryHealth.rollbackVersion`.
  - `Tag.color` is a token name.

### From LV-014
- Query params: `tag` (any of), `excludeTag` (none of), `includeTesting`. Invalid with 422: `tag=testing` without `includeTesting`, and the same id in both `tag` and `excludeTag`.
- `Ticket.tags` holds sorted ids. The requester view carries system tags only.
- Errors: `POST /tickets/{id}/tags {tagId}` and `DELETE /tickets/{id}/tags/{tagId}` return 403 `system_tag`, 422 `tag_unknown`/`tag_inactive`, 409 `too_many_tags` (20) and 429.
- `GET /tags?kind=&includeInactive=`. Employees and platform admins get 403.
- LV-020: apply `migrated-history` in system scope with `added_by = NULL`. Seed `tags.py` skips work items that are not seeded.

### Security review (LIVE surfaces)
- **High:**
  - LR-1: a real alert on a host renamed `canary-*` became a hidden `testing` item.
- **Medium:**
  - LR-2: shadow candidates read PROD at their own classification cap, and their counts are a covert channel.
  - LR-3: a second flow for a source skips the shadow check and the canaries.
  - LR-4: a canary can force a healthy version into `degraded`.
  - LR-5: an analyst can hide an incident in `knots-canary`.
  - LR-6: the mock-world admin token is not separated, and tenants are not isolated.
  - LR-7: a failed PROD run loses its batch.
  - LR-8: the scratch database defaults to the PROD server.
- **Low:**
  - LR-9: the reset's local-only guard can be bypassed with `?host=`.
  - LR-10: plain http is allowed to numeric hosts.
  - LR-11: product error text reaches connector errors.
  - LR-12: system scope can be switched on from any `app_rw` session.
  - LR-13: a priority change gives SLA clocks to `testing` items.
  - LR-14: the browse `href` accepts `/\host`.
  - LR-15: the scenario gate can be weakened by deleting scenarios.
- Three fix agents run in parallel (see the table). Every finding gets a regression test from the reviewer's PoC.
