# Canaries and rollback (`vibesoar_api.canary`, LV-013)

The API side of PROD canaries ([ADR 0015](../../../../../docs/adr/0015-continuous-testing-of-flows-and-automations.md), LIVE L7 and L10). The canaries run in the worker ([`vibesoar_worker.canary`](../../../../worker/src/vibesoar_worker/canary/README.md)).

## Routes (under `/api/v1`, paths and models from `vibesoar_contracts.routes`)

| Operation | Route | Who | Notes |
|---|---|---|---|
| `listCanaryRuns` | `GET /canary/runs` | `canary.read`: platform admins, SOC leads, auditors | `Page[CanaryRun]`, newest first; filters `flowId`, `automationId`, `status`, `trigger`; cursor (`422` when invalid). A run's canary work item (`ticketId`) is named only to callers who may read that item (platform admins see no business data by default) |
| `getCanaryOverview` | `GET /canary/overview` | `canary.read` | `CanaryOverview`: one `CanaryHealth` per flow with a version in PROD and per automation rule. For a flow only the canaries of the version PROD runs count. `passing`/`failing` from the last finished run, `unknown` when there is none or it was an `error`; `consecutiveFailures`, `lastFailureAt`, `lastFailedStep`; `degraded` and `rollbackVersion` (`previous_prod_version`) |
| `rollbackFlow` | `POST /flows/{flowId}/rollback` | any platform admin | Body `FlowRollback` (`fromVersion`, `toVersion`, `reason`), returns `Flow` |

## Rollback (L10)

`vibesoar_policy.rollback_allowed` decides; the role is checked before the flow is loaded, so nobody else learns which flows exist.

- Only away from a **degraded** version (`409 not_degraded` otherwise: any other change to PROD is a deploy and a four-eyes promotion), only to the previous PROD version (`409 no_previous_version` when there is none), and only exactly as confirmed (`409 version_mismatch` for a stale view). Others get `403`, an unknown flow `404`.
- One click, no second person: it returns to what was approved before. The author of the degraded version may roll back too.
- The degraded version is retired and keeps `degradedAt`, so it is never a rollback target again; the target runs in PROD with `restoredBy`/`restoredAt`, its original `promotedBy` (the four-eyes approval) stays. The database checks the target again (a clean TEST run): if it refuses, `409 refused_by_database` and nothing changes.
- One `flow.rolled_back` event (aggregate `flow`, payload `flowId`, `fromVersion`, `toVersion`, `degradedCanaryRunId`, `reason`): one audit record and, as for every flow event, no activity entry (a flow belongs to no work item). The worker's canary watcher starts a `rollback` canary for the restored version within 10 s.
- Rate limit: 10 rollbacks per minute and caller (`429`).
- The route commits before it answers (FT-002): the flow page refetches at once (`tests/notebooks/test_commit_before_answer_flows.py`).

## Tests (`apps/api/tests/canary/`)

Roles; paging and filters; the canary item named only to readers; the overview's health, degradation and rollback offer; the rollback itself (audit record, no activity), every refusal; no canary item in any queue for auditors, SOC leads and analysts. The end-to-end acceptance (a broken version caught, rolled back, a passing canary) is in `apps/worker/tests/canary_runs/test_acceptance.py`.
