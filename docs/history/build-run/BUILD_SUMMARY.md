# KNOTS BUILD: summary

The build run of 2026-11-02 to 2026-11-04 implemented three designs. Plan: [BUILD_PLAN.md](BUILD_PLAN.md). Every issue with its notes: [BUILD_PROGRESS.md](BUILD_PROGRESS.md). Per design: [CONFIG_SUMMARY.md](../config/CONFIG_SUMMARY.md), [CONNECTORS_SUMMARY.md](../connectors/CONNECTORS_SUMMARY.md), [LAYERS_SUMMARY.md](../layers/LAYERS_SUMMARY.md).

| Design | ADR | What a bank gets |
|---|---|---|
| Configuration as versioned content | [0017](../../adr/0017-configuration-as-versioned-content-rbac-first.md) | The access rules (RBAC, approvals, need-to-know) are YAML in git. They go through a compiler, guardrails, access suites and an impact report. Promotion needs four-eyes and owner approval, and is followed by shadow evaluation, degraded marking, rollback and evidence bundles. Admin → Access configuration shows all of it read only, with an optional matrix editor (off by default). |
| Connectors and actions as versioned content | [0018](../../adr/0018-connectors-and-actions-as-versioned-content.md) | The 17 product integrations are declarative definitions in `connectors/`, with action scripts in a Landlock sandbox and requests only through the broker and its egress allowlist. Before PROD each version gets generated checks, scenarios and a read shadow, then owner approval and four-eyes. Canaries, an emergency stop and evidence follow. Admin → Connectors shows the request that fetches Defender data. |
| Bronze, Silver and Gold layers, optional lakehouse | [0019](../../adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) | A sealed, hash-chained Bronze store of every item the intake receives, and the lineage of a work item down to its raw items. The raw view is audited. Recorded shadows and reprocessing go through four-eyes. An optional Databricks backend keeps a copy only, is activated with conformance, owner approval and a second admin, and is not in the default image. Databricks hunts run as named, parameterised templates; there is no free SQL. |

## Your decisions during the run

- **2026-11-03, change items:** "The change management system is external to this platform." Every life cycle now takes a mandatory justification (20 to 2000 characters) instead of an `SVC-REQ` (BD-001).
- **2026-11-04, the HR factors of UEBA:** "Classify HR as confidential." The HR envelope is `confidential` with need-to-know `hr`. Nobody in the demo realm has `cid`.
- **Still open, yours:** whether the matrix editor is on in the demo stack. That needs `VIBESOAR_CONFIG_UI_EDITOR=local` and a writable repository mount for the API; both are off today.

## Verification

- **Every merge** ran `make check` in its worktree: mypy strict, ruff, pytest, tsc, ESLint, Vitest, the access suites, the flow scenarios and the connector checks. Since BD-003, the wall-clock benchmarks run alone in `make py-bench`.
- **Final run on c6f7929, isolated stack:**
  - live reset: 41 of 41 items verified, the operators 0 failed;
  - full e2e: **102 passed, 0 failed**;
  - `demo-play` 0 failed;
  - `demo-showcase` passed;
  - `vs-audit verify` OK (3800 records);
  - `vs-layers verify` clean (2027 intact).
- **knots-test at c6f7929:**
  - live reset in 17 min, demo-play 0 failed, audit OK;
  - smoke 21 of 21 direct and 20 of 20 through the proxy;
  - snapshot `demo-ready` taken.

## Security reviews

Each design ended with a review of its new surface. Every High and Medium finding is fixed with a test that fails without the fix. The rows are in `docs/threat-model.md` sections 14 to 16.

| Review | High | Medium | Examples |
|---|---|---|---|
| Config (CF-040) | 1 | 8 | The impact report cut its rows before counting gainers. Contributors were found by date, not ancestry. One person could be both owner approver and promoter. Team need-to-know grants reached no decision. |
| Connectors (CN-040) | 0 | 8 | An activation could borrow an older audit record. A broad allowlisted network could reach KNOTS's service networks. A failed read counted as proven pure. Approvals were not re-checked at execution. |
| Layers (LY-040) | 1 | 10 | A connector rollback never took effect after CN-040's fix. The app's role could forge raw evidence or pre-seal an hour. An owner approval could be used twice. Hunt templates allowed comma joins. |

The Low findings are recorded with their tests or reasons: CF-R10 to R21, CN-R11 to R24, LY-R11 to R25.

## Open items worth knowing

- **knots-test:**
  - the connectors' first changes (K16) still need a homelab wrapper through the reset tunnel (`make homelab-connector-changes`);
  - the config change C14 needs the 24 h shadow evaluation, so reset the day before.
- **UEBA:** the peer baselines from the lakehouse are read, but no factor names the lakehouse as its source yet (SIMPLE's rules and flow).
- **Layers:**
  - `goldOpened` and the verified hours on Admin → Layers stay 0;
  - no task calls `export_silver`;
  - Gold counts cover the 14-day retention, not 24 h.
- **Config:**
  - the break-glass banner has no acknowledge route;
  - the shadow evaluation counts `authorize()` decisions only;
  - the web UEBA view shows only the public score.
- **Tests to watch:** `test_role_review.py::test_a_black_holed_idp_never_blocks_other_sessions` is a wall-clock test that missed by 11 ms once under load.

## knots-prod

The tag `knots-build-2026-11-04` (c6f7929) was deployed on 2026-11-04 with your OK:
- a backup first;
- Keycloak recreated for the realm's new groups;
- a live reset, 17 min, demo-play 0 failed, audit OK;
- smoke 21 of 21 direct and 20 of 20 through the proxy;
- snapshot `demo-ready` (`make homelab-demo-ready` restores it before a demo).
