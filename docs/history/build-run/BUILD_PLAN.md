# KNOTS BUILD: plan of the run (started 2026-11-02)

The fifth run. It builds the three designs the user accepted on 2026-11-02, with every open decision as recommended:

| Design | ADR | Backlog | Issues |
|---|---|---|---|
| Configuration as versioned content, RBAC first | [0017](../../adr/0017-configuration-as-versioned-content-rbac-first.md) | [CONFIG_BACKLOG.md](../config/CONFIG_BACKLOG.md) | CF-001 … CF-040 (C1–C14) |
| Connectors and actions as versioned content | [0018](../../adr/0018-connectors-and-actions-as-versioned-content.md) | [CONNECTORS_BACKLOG.md](../connectors/CONNECTORS_BACKLOG.md) | CN-001 … CN-040 (K1–K18) |
| Bronze, Silver, Gold and an optional lakehouse backend | [0019](../../adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) | [LAYERS_BACKLOG.md](../layers/LAYERS_BACKLOG.md) | LY-001 … LY-040 (LAYERS L1–L18) |

The backlogs are the specification: Owns, tasks and acceptance criteria per issue. This file only sets the order across them. Run state: [BUILD_PROGRESS.md](BUILD_PROGRESS.md).

## 0. Rules (from the user, unchanged)

- One worktree and one agent per issue, briefed with `scripts/orchestration/AGENT_BRIEF.md` plus the issue; merged one at a time with `scripts/orchestration/mergeseq.sh`; nothing heavy in parallel with a merge; at most 4 agents at a time; at most 3 attempts per issue.
- Never weaken a test, an acceptance criterion or a security rule. No real names, customers or credentials. Never edit files outside this repository.
- Agents never touch the user's running stack (`vibesoar-*`, the `vibesoar` database) or a stack they did not start; isolated stacks use the slots of each backlog (`knots-cf-k`, `knots-cn-k`, `knots-ly-k`) and are torn down afterwards.
- Push `main` and tags to `origin` (GitLab) and to the bare repository on knots-test, never a force push. knots-test may be deployed from `main`; **knots-prod only with the user's OK**.
- Frozen paths (contracts, migrations, kernel, policy) only by the issue that owns them; anything else goes to "Contract change needed" and the orchestrator applies it as a `[CONTRACT]` commit.

## 1. Order across the backlogs

The three wave-0 issues own the same files (`packages/contracts*`, `packages/db/.../models.py`, the migration chain, `engine.RULES`, `docs/glossary.md`, `test_contract_routes.py`), and CF-010 then owns the whole policy package. So:

| Step | Issues | Mode | Why |
|---|---|---|---|
| B0 | CF-001 → CN-001 → LY-001 | one at a time | shared contracts, models and migrations; each migration takes the next free number when its issue starts (0019, 0020, 0021 if nothing else lands) |
| B1 | CF-010, CN-010, LY-010 | parallel | disjoint: `packages/policy/`, `connector-sdk` kinds and mocks, the new `packages/layers/` |
| B2 | CF-011, CF-012, CN-011, CN-012 | parallel (4) | then LY-011, LY-012 as the first ones merge |
| B3 | CN-013, CN-014, CF-020, CF-021 | parallel | CF-020 and CF-021 unlock the connectors' N2 (K11) |
| B4 | rest of C2 (CF-022, CF-023, then CF-024), Y2 (LY-020, LY-022, LY-023, then LY-021) | at most 4 at a time | |
| B5 | N2 (CN-020 … CN-024), C3 (CF-030, CF-031) | at most 4 | N2 only after CF-020 and CF-021 are merged |
| B6 | CF-040, N3 (CN-030, CN-031), Y3 (LY-030, LY-033, then LY-031, LY-032) | at most 4 | Y3 after CN-012, CN-020, CN-021; CF-053 is "later", so K9's env-derived resolver |
| B7 | CN-040, LY-040 | parallel | end to end, security reviews, threat model sections 15 and 16 |

Within a step, the backlog's own wave rules apply (an issue that "starts as the first one finishes" waits for that merge).

## 2. Milestones

- After each backlog's wave 1 (behaviour unchanged): push `main`, deploy knots-test, smoke.
- After CF-040, CN-040 and LY-040: e2e on an isolated stack, `make demo-showcase`, deploy knots-test with a reset, propose a knots-prod tag.
- A short status to the user at each milestone and when a decision is needed; a summary file (`BUILD_SUMMARY.md`) at the end.

## 3. Run issues (decided during the run)

### BD-001 A mandatory justification instead of a change work item (user, 2026-11-03)

- **Why:** C7 (and K15, the layers' change item) required an `SVC-REQ` the deployer can read. A platform admin reads no work item (G6), so no admin could ever deploy a change. The user decided: **the change management system is external to KNOTS; rename the fields to a mandatory justification.**
- **Owns:** everything that carries the change work item today, and only those parts:
  - contracts: `vibesoar_contracts.config`, `.connector_content`, `.layers`, `fixtures.py`, `routes.py` if needed, `openapi.json`, `packages/contracts-ts` (regenerated);
  - one new migration `0022_change_justification.py` (`down_revision` the head when it starts): `change_ticket_id` columns become `justification` (text) on `config_versions`, `connector_versions`, `reprocess_runs`, `layer_backends` and wherever else they exist; the `SVC-REQ` format checks are replaced by a length check; data migrated (an existing id becomes the text `"Change work item <id>"`);
  - `packages/db/src/vibesoar_db/models.py` and the schema tests of 0019, 0020 and 0021 that assert the old columns;
  - policy: `vibesoar_policy.config.gate`, `vibesoar_policy.connectors`, `vibesoar_policy.layers` (the `change_item` checks) and their tests;
  - API: `vibesoar_api.config` (CF-020), `vibesoar_api.connector_content` (CN-020), `vibesoar_api.config_evidence` (CF-024), `config_runtime` and the worker's `config/core` copy (byte-identical), and their tests;
  - `scripts/demo_config.py` (CF-023: no `SVC-REQ` by pfrei any more; admin1 deploys v2 with a justification) and its test;
  - docs: ADR 0017 (C7), ADR 0018 (K15), ADR 0019 (the change item of LAYERS L9 and L14), `CONFIG_BACKLOG.md`, `CONNECTORS_BACKLOG.md`, `LAYERS_BACKLOG.md` (one note each), `docs/runbook.md`, `docs/glossary.md`, the module READMEs.
- **Rules:**
  - The justification is **mandatory** wherever a change item was required, and it is required from the same step on (deploy to TEST; promotion, rollback, emergency stop and resume, break-glass, reprocessing, backend activation where they required it). Plain text, trimmed, 20 to 2000 characters, no control characters; never rendered as HTML, never logged; stored on the version or run, carried in the audit record of the step and in the evidence bundle.
  - No work item is read, created or noted any more for these life cycles: each step writes exactly one audit record and **no activity entry** (there is no ticket). State this in the ADRs as the answer to the global "one activity entry" rule for these admin life cycles.
  - The gate check `change_item` becomes `justification` (present and valid), with its own refusal reason; nothing else in any gate changes. No guardrail changes.
  - No other behaviour changes; every existing test that asserted the work item is changed to assert the justification, never deleted.
- **Acceptance criteria:**
  - [ ] no `changeTicketId`, `change_ticket_id` or `change_item` remains in code, contracts or migrations after 0022 (except the migration history itself); a grep test proves it
  - [ ] a deploy without a justification, or with one under 20 characters, is refused; with one, admin1 deploys, sbrunner approves as owner and admin2 promotes without anyone reading a work item (API test, and `make demo-config` on an isolated stack reaches "v2 in TEST")
  - [ ] migration up and down on a scratch database with an existing change id migrated to text
  - [ ] `make check` passes
