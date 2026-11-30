# KNOTS Simple Identity Governance: segregation of duties (`simple-sod`)

The decision flow that checks every access request from the staff portal for segregation-of-duties (SoD) conflicts. Stage `assess`, decision point `identity_sod`, fail closed ([ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)).

## What it does

When someone asks for an entitlement in the portal, KNOTS creates the work item `ACC-REQ-…`, routes the approvals (line manager, then owner) and asks this flow about it. The flow sees what KNOTS gives it and nothing else:

| Context field | Meaning |
|---|---|
| `entitlementId`, `entitlementKind`, `riskClass` | the requested entitlement from the portal catalog |
| `holdings` | every other catalog entitlement the person holds (`heldSince`) or has requested (`heldSince` null) |
| `catalogConflicts` | the conflicts the KNOTS catalog declares (used by the KNOTS default only) |

It answers with one assessment:

| Situation | Verdict | Risk | Findings |
|---|---|---|---|
| conflict with an entitlement the person **holds** | `reject` | `high` | `sod_conflict` (`identity.sod.conflict_held`) |
| conflict with an entitlement the person has **requested** | `review` | `high` | `sod_conflict` (`identity.sod.conflict_requested`) |
| no conflict, entitlement `high` or `critical` | `review` | its risk | `privileged_entitlement` |
| no conflict otherwise | `acceptable` | its risk | none |
| input it cannot read | `unknown` | `high` | `input_missing` |

**What KNOTS does with it.** The flow's conflicts are added to those of the KNOTS catalog check, which always shows (a flow can add conflicts, never remove one). They appear in the portal (for the person concerned and the assigned approvers; a requester who asked for someone else only learns that a conflict exists) and in the approvers' inbox. The work item's activity gets one system note with the verdict, the risk and the flow version ("KNOTS Simple Identity Governance, flow simple-sod v3"). The verdict never approves or rejects anything: the routed approvals and the four-eyes rules are unchanged, and nothing is granted by the flow.

**Without this flow in PROD**, or when its run fails, every request is `unknown` with risk `high` (fail closed), the note says it was not assessed, and the approvers see the catalog check's conflicts only. Approvers cannot decide a step while the assessment is pending, for up to 2 minutes (`409 sod_assessment_pending`).

## How to change it

Everything a bank usually tunes is in the parameters cell of `flow.ipynb`:

- `sod_matrix`: the pairs of entitlement ids nobody may hold together. A pair applies both ways. Use the ids of the portal catalog (`GET /portal/entitlements`).
- `review_risk_classes`: risk classes that always need a review, even without a conflict.
- `conflict_risk`: the risk class of a request with a conflict.

The portal's preview before sending, and the floor after it, are the catalog's declared conflicts (`sodConflictsWith`): a pair you add here shows once the flow has assessed the request; a pair you remove here still shows while the catalog declares it. Keep the catalog and this matrix in step.

To change the logic (for example: a conflict with a requested entitlement should also reject), edit the `assess` cell. Findings must use the kinds and message keys of the capability's catalog (`identity.sod.*`, listed in `vibesoar_worker.identity.decision_spec`); anything else is rejected and the request falls back to `unknown`/`high`.

Then prove the change:

1. `make flow-test NAME=simple-sod`: the unit test must pass at 100 % coverage. Extend `test_flow.py` for your rule.
2. Add or change a scenario in `scenarios/` (payload in `scenarios/payloads/`), for example your new pair, and run `make flows-scenarios`.
3. Commit, deploy to TEST, run the scenarios and a shadow run in KNOTS (`/admin/flows`): the shadow diff shows which verdicts and finding kinds your change moves in PROD before anyone promotes it. Another platform admin promotes it (four-eyes); the canary `flow-simple-sod` checks it in PROD.

## Scenarios

| Scenario | Expected |
|---|---|
| `payments-release-for-a-payments-initiator` | holds `payments-entry`, asks for `payments-release`: `reject`, `high`, `sod_conflict`; a colleague who only awaits `payments-entry`: `review` |
| `clean-request-has-no-conflict` | read-only Payments Hub for Finance staff: `acceptable`, `low` |
| `unreadable-request-fails-closed` | no entitlement in the context: `unknown`, `high` |
