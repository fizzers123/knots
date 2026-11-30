# KNOTS Simple Identity Governance: joiner, mover, leaver (`simple-jml`)

The decision flow that proposes the access changes of a joiner, a mover or a leaver. Stage `assess`, decision point `identity_jml`, fail closed ([ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)).

## What it does

When IAM plans a joiner (`ACC-JNR-…`), a mover (`ACC-MVR-…`) or a leaver (`ACC-LVR-…`) in KNOTS (`POST /identity/joiners`, `/movers`, `/leavers`), KNOTS makes its plan from the role templates and asks this flow for a proposal. The flow sees:

| Context field | Meaning |
|---|---|
| `lifecycle` | `joiner`, `mover` or `leaver` |
| `templateId`, `templateGroupIds` | joiner: the role template and its groups |
| `fromTemplateId`, `fromTemplateGroupIds`, `toTemplateId`, `toTemplateGroupIds` | mover: the old and the new role |
| `held` | every entitlement the person holds or awaits: directory groups and portal application roles (`entitlementId`, `kind`) |

It answers with one assessment, verdict `review` (a person always approves), whose findings are the proposal:

- **joiner:** `grant_proposed` for every birthright entitlement (`identity.jml.grant_birthright`) and every group of the role template (`identity.jml.grant`) the person does not hold yet;
- **mover:** `grant_proposed` for the new role's missing groups; `removal_proposed` for the old role's groups the new one does not have (`identity.jml.removal`) and, with `remove_outside_role_on_move`, for every other entitlement outside the new role (`identity.jml.removal_outside_role`);
- **leaver:** `removal_proposed` for everything held (`identity.jml.removal_leaver`);
- `privileged_entitlement` (risk `high`) for each privileged entitlement in the proposal; `nothing_to_change` when there is nothing to do; `more_proposed` with a count beyond 50 findings;
- input it cannot read: `unknown`, risk `high` (`input_missing`).

**What KNOTS does with it.** The work item's activity gets one system note with the proposal, the risk and the flow version ("KNOTS Simple Identity Governance, flow simple-jml v2"), for the approver and IAM. **Nothing is granted or removed by the flow**: KNOTS executes its own plan only after the approvals the four-eyes rules require, exactly as before. Where the proposal and the plan differ (for example a group outside the new role that the plan keeps), IAM decides.

**Without this flow in PROD**, or when its run fails, the note says the work item was not assessed (`unknown`, risk `high`).

## How to change it

The parameters cell of `flow.ipynb`:

- `birthright`: entitlements every joiner gets, whatever the role (default: the office users group).
- `privileged_entitlements`: entitlements flagged when they are granted or removed.
- `remove_outside_role_on_move`: whether a mover also loses what lies outside both roles.
- `max_findings`: where the proposal is cut off with a count (at most 50, the contract's limit).

To change the logic (for example: birthright entitlements per location), edit the `assess` cell; the findings must use the catalog's kinds and keys (`identity.jml.*`, `vibesoar_worker.identity.decision_spec`). Then `make flow-test NAME=simple-jml` (100 % coverage), a scenario for the new rule (`make flows-scenarios`), TEST, a shadow run, four-eyes promotion and the canary `flow-simple-jml`, as for every flow.

## Scenarios

| Scenario | Expected |
|---|---|
| `leaver-loses-every-entitlement` | an IT Operations leaver: every group and role `removal_proposed`, the network security group flagged, risk `high` |
| `joiner-gets-birthright-entitlements` | a Finance Accountant joiner: birthright and role groups `grant_proposed`, risk `low` |
| `mover-drops-the-old-role` | a client advisor moving to Finance: Finance groups granted, the client advisory group removed, risk `medium` |
