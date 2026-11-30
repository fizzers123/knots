# KNOTS config: summary of the run (2026-11-04)

The fifth run, after VibeSOAR, KNOTS, KNOTS LIVE and GAPS: configuration as versioned content, RBAC first, as the user asked on 2026-11-01 ("the RBAC things we discussed should at the end just be configurable by the admin", "the main config of the app should be versioned as well"). The plan is [CONFIG_BACKLOG.md](CONFIG_BACKLOG.md), the design [ADR 0017](../../adr/0017-configuration-as-versioned-content-rbac-first.md) (accepted with C1 to C14 as recommended; C7 amended by BD-001), the run state [BUILD_PROGRESS.md](../build-run/BUILD_PROGRESS.md).

## What you get

| Issue | What you get |
|---|---|
| CF-001 Contracts, migration, kernel and realm | Migration 0019 (`config_versions` with insert-only content and a status state machine, checks, access test runs, shadow evaluations, impact reports, append-only `config_activations`, `config_loads`); `vibesoar_contracts.config`; `policyVersion` on every audit record of a request; the realm group `ciso-office` with `sbrunner` |
| CF-010 One `PolicySet` | Every rule table in one frozen value, `active_policy()`; the golden snapshot `policy-2026-11.json` |
| CF-011 The RBAC document | `config/baseline/rbac/*.yaml` = today's rules; the safe YAML reader, the strict schema and the compiler; the guardrails G1 to G17 in code; the sweep (about 650 000 decisions); the access suites; the promotion gate. Every policy test runs on the code tables and on the compiled document |
| CF-012 The API reads the active policy | The lists (`reader_scope`), queues, JIT and the action inbox follow the active version, not the code tables |
| CF-020 The life cycle in the API | Sync with validation, deploy to TEST with a justification, impact report, owner approval bound to the hashes, four-eyes promotion, degraded, a bounded rollback; `vs-config check|verify|activate` (break-glass with a signed checkpoint) |
| CF-021 Loading and shadow | Every API and worker process polls the activation (≤ 5 s), verifies the value, its record, the guardrails and the suite before it swaps; one snapshot per request and job; the shadow evaluation as counts |
| CF-022 Impact and simulation | "What changes for whom" (gainers, losers, read counts) and "what would this person see and do", audited, never an oracle |
| CF-023 The demo content | `config/rbac/` with 78 access cases in 6 suites (20 pinned); the reset step `config`: version 1 in PROD, the demo change C14 as version 2 in TEST |
| CF-024 Evidence and point in time | The evidence bundle per version (JSON, markdown, printable page) and as-of with the directory facts of the time |
| CF-030 Admin → Access configuration | Domains, versions, the diff as a role × action matrix, impact, simulation, suites, the shadow chart, the gate, owner approval, promotion, degraded, rollback, evidence and as-of |
| CF-031 The matrix editor | Forms that write the YAML a person would write, behind `VIBESOAR_CONFIG_UI_EDITOR` (off by default and in compose): a plumbing-only git writer for `config/` only, a GitLab merge request stub |
| CF-040 End to end, the first change, review | `e2e/tests/13-config.spec.ts` (below); the security review (1 High, 8 Medium, all fixed by the CF-040 contract change); threat model section 14 (CF-T1 to CF-T15, each mitigation with its test); `e2e/operators/config.op.ts` (the demo change by its people); demo script add-on E and the CISO demo's step 7 |

## The first change

The demo change C14 (`needToKnow.hr.grantedToTeams: [insider-risk]`) went through the whole pipeline on the isolated stack: admin1 committed and deployed it with a justification (the reset), its impact report named `pfrei` as the only gainer, admin1 was refused as its promoter, its shadow evaluation completed against PROD, `sbrunner` approved it for the CISO office, `admin2` promoted it, every process loaded it, and `pfrei` reads the HR context `uebaHr` unmasked (one sensitive-read record; an auditor and SOC L1 still get it masked).

Two things were needed for that, both in the CF-040 contract change (threat model CF-R17 and CF-R20):

- **The rule had no effect.** A version's `grantedToTeams` reached no decision: the masking only knew per-person grants, which nothing fills. Now the active version's attributes are bound with its rules in every request and job, and a team of the active version holds the topic, never above the role ceiling, the clearance or the membership.
- **The class was wrong.** The UEBA worker classified `uebaHr` as `cid`, and nobody in the demo realm has `cid` clearance. The user decided (2026-11-04): HR data is employee data, not client-identifying data, so the envelope is `confidential` at its source, still restricted to the need-to-know topic `hr`. The realm is unchanged.

GP-009, the user's own rule, was then withdrawn as a version of its own (its access cases changed, so the CISO office approved it), promoted as an emergency narrowing (A. Vogel lost `FW-REQ-31402` and `FW-REQ-47950`), marked degraded by `pfrei`, rolled back by admin1 in one click, and A. Vogel read both again.

## Proof

| Where | Result |
|---|---|
| e2e, isolated stack `knots-cf-4` (CF-040), with the CF-040 contract change applied | Live reset 13 min 17 s (`vs-audit verify` OK, 3053 records); the full suite 84 passed, 3 failed in 54.5 min: all nine steps of `13-config` passed; the 3 failures are not of this issue (`08-connectors` reads the `connector.degraded` record once, right after the status turned, before the audit writer wrote it, and its audit step follows; `10-roles` expects the admin menu without LY-021's "Layers"); `make demo-play` afterwards 0 failed, 2 blocked by product rules |
| After the HR reclassification (the user's decision on C14), slot `knots-cf-4` | Live reset 14 min 40 s, every stored `uebaHr` envelope `confidential`, `pfrei` still `confidential` clearance (realm unchanged); `13-config` 9 of 9 passed; `make demo-play` 0 failed, 2 blocked by product rules; `make check` with the reworked contract change passed (pytest 14 284 passed, vitest 351 and 1891) |
| `make check` | With the contract change applied: typecheck, lint, `py-bench`, `config-test`, `flows-test`, `flows-scenarios` and `connectors-test` pass; pytest 14 244 passed, 39 errors in `apps/api/tests/lineage` only, which build Bronze rows hours before now and find no partition for the previous day between midnight and the early morning UTC (40 of 40 pass at 05:48 UTC; not touched by CF-040); vitest 351 and 1891 passed |
| knots-test, knots-prod | Pending: steps 2 and 3 of "After the issues" (the orchestrator; `config.op.ts` plays the demo change on knots-test once its shadow evaluation of 24 h is complete; production only on the user's word) |

## Security review (CF-040)

One High and eight Medium findings, each fixed with a test in the CF-040 contract change ([threat model section 14](../../threat-model.md), CF-R1 to CF-R8, CF-R20): gainers cut from a large impact report (High); contributors since PROD by date instead of ancestry; one person as owner approver and promoter; the "no case removed" check bound to an old PROD; approval-step changes labelled by their count; the loader trusting an older record of the version and a forged baseline; a deeply nested document wedging sync; records outside a request without `policyVersion`; team-held need-to-know never reaching a decision. Two Lows fixed alongside (break-glass past `restorePrevious: blocked`; the owner approval of a narrowing whose cases changed, missing in the UI). CF-031's residual (the commit before the database transaction) is Low: nobody gains rights or can be framed; the proposal record is missing from the audit trail (CF-R15).

## Open items

- The Lows CF-R10 to CF-R15, CF-R19 and CF-R21 of the threat model, and the unconfirmed CF-R18.
- The web app shows the public UEBA score only; showing the HR factors to the people who now receive them is a follow-up.
- The shadow evaluation sees what `authorize()` decides, not single reads and lists (CF-R19); the impact report's read counts cover reads.
- The demo needs the shadow evaluation of 24 h: reset the day before (homelab snapshot); the e2e stacks run 1 h and 1 decision.
- `app_rw` can still forge an outbox event the audit writer chains (CF-T7, LT-C5); GitLab with verified pushers or signed commits before production (KT-N7, CF-T9).
- The later domains CF-050 to CF-055.
