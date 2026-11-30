# KNOTS Simple Firewall Rule Management: recertification selection

The decision flow that selects the **firewall rules due for a review** (stage `assess`,
decision point `firewall_recertification`, [ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)).
KNOTS asks it about every rule after a rulebase import and at least once a day. The rule's
entity drawer shows the selection with its reasons and "By KNOTS Simple Firewall Rule
Management, flow simple-firewall-recert v<n>".

A selected rule joins its business owner's next recertification campaign (`FW-RCT`), next
to the rules whose yearly review is due anyway. The flow can **add** rules to a review; it
can never remove a rule whose review is due, and it approves nothing: only the business
owner confirms a recertification. Orphaned rules keep their own `FW-RCT` from the import
(they have no owner to send a campaign to).

## Why a rule is selected

| Finding | Default severity | When |
|---|---|---|
| `orphaned` | medium | No request ticket is recorded for the rule |
| `unused` | medium | No hits in 90 days, and no hit for `unused_days` |
| `any_any` | high | Any source to any destination (an enabled rule) |
| `owner_left` | high | The business owner is no longer active (a leaver) |
| `review_due` | low | The yearly review date has passed |
| `input_incomplete` | high | KNOTS could not describe the rule: `unknown`, and campaigns include it |

The verdict is `selected` with at least one reason, else `not_selected`; the risk class
is the highest reason's severity. **Input** (built by KNOTS, `context`): `ruleId`,
`policy`, `orphaned`, `businessOwnerId`, `ownerActive`, `hits90d`, `lastHitAt`,
`nextReviewAt`, `assessedAt`. No lookups.

**Without a promoted flow** KNOTS uses today's selection
(`vibesoar_worker.firewall.decision_spec.recertification_default`): orphaned or review
due is selected, any other rule is not, shown as "By the KNOTS default".

## How to change it

1. Change the **parameters cell**: `select_orphaned`, `select_unused`, `unused_days`,
   `select_any_any`, `any_any_needs_all_services`, `select_owner_left`,
   `select_review_due` and `severity`. For example, a bank with a stricter usage policy
   sets `unused_days = 60`.
2. Or change the logic. Finding kinds and message keys stay in the catalog
   (`firewall.recert.<kind>`); a flow writes no free text.
3. Prove it: `make flow-test NAME=simple-firewall-recert`, the scenarios in `scenarios/`,
   then TEST, a shadow run and promotion by another platform admin. The canary
   `flow-simple-firewall-recert` checks PROD afterwards.

## Scenarios

| Scenario | Expected |
|---|---|
| `orphaned-and-unused-rules-are-selected` | Rule #12 (no request) and rule #61 (unused for almost a year) selected with their reason; rule #88 (used, FW-REQ-31402, active owner) not selected |
| `any-any-rule-of-a-leaver-is-selected` | A temporary any-to-any vendor rule whose owner left: selected, high, both reasons |
