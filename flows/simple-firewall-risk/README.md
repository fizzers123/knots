# KNOTS Simple Firewall Rule Management: change risk

The decision flow behind the **risk assessment of a firewall change** (stage `assess`,
decision point `firewall_change_risk`, [ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)).
KNOTS asks it about every proposed rule change (a `FW-CHG` work item) and shows the
result to the approvers: "Assessment pending", then the verdict, the risk class, the
findings and "By KNOTS Simple Firewall Rule Management, flow simple-firewall-risk v<n>".

The assessment **informs** the four-eyes approval. It never approves, rejects or pushes a
change: the rule's business owner and an approver of the owner group still decide, and
the requester never can.

## What it checks

| Finding | Default severity | When |
|---|---|---|
| `widens` | high | The proposal allows something the rule does not allow today (sources, destinations, services, zones, switching it on, deny to accept) |
| `conflict` | high | Another rule overlaps and decides the opposite (accept against deny) |
| `shadowed_by` | medium | An earlier rule matches all of the proposal's traffic: the change has no effect |
| `shadows` | medium | The proposal matches all traffic of a later rule, which never matches again |
| `blocks_traffic` | medium | Flows of the last 90 days would be denied (counts only) |
| `overlap` | low | Another rule matches part of the same traffic |
| `unused` | low | No hits in the window |
| `usage_unknown` | high | The traffic log could not be read (fail closed) |
| `rulebase_unknown` | high | The rule base lookup does not contain the rule (fail closed) |
| `input_incomplete` | high | KNOTS could not describe the change (fail closed) |

The risk class is the highest of the change kind's base risk (`narrow` low, `disable`
medium, anything else high) and every finding's severity. The verdict follows the risk
(`acceptable`, `review`, `reject`), or is `unknown` when a fail-closed finding is present.
The logic is the one of KNOTS' Python check (`apps/api/src/vibesoar_api/firewall/risk.py`);
`apps/api/tests/firewall/test_simple.py` proves that both decide alike with the shipped
parameters.

**Input** (built by KNOTS, `context`): `ruleId`, `firewallId` (`device:<firewall>`),
`kind`, `current` and `proposed` (normalised policies), `usage` (`windowDays`,
`complete`, `hits`, `affectedFlows`, `affectedSources` as a count). **Lookup:**
`knots.lookup_rulebase(firewallId)`. Without a promoted flow, or when a run fails, KNOTS
records `unknown` with risk `high` (fail closed; there is no Python default).

## How to change it

1. Change the **parameters cell**: `base_risk`, `other_kind_risk`, `severity` (per
   finding), `unused_hits_max`, `blocks_traffic_min_flows`, `verdict_for_risk`,
   `unknown_impact` (the findings that make a change `unknown`) and `max_rule_findings`.
   For example, a bank that treats every blocked flow as high sets
   `severity["blocks_traffic"] = "high"`.
2. Or change the logic in the cells below it. Finding kinds and message keys must stay in
   the capability's catalog (`firewall.change.<kind>`,
   `apps/worker/src/vibesoar_worker/firewall/decision_spec.py`); a record outside it is
   rejected and the change falls back to `unknown`/`high`. A flow writes no free text.
3. Prove the change: `make flow-test NAME=simple-firewall-risk` (100 % coverage), and the
   scenarios in `scenarios/` (`make flows-scenarios`). Add a scenario for what you
   changed; at least two scenarios must expect different outcomes.
4. Commit, deploy to TEST, run the scenarios and a shadow run in KNOTS (`/admin/flows`);
   another platform admin promotes it. The canary `flow-simple-firewall-risk` then checks
   PROD every 15 minutes.

## Scenarios

| Scenario | Story | Expected |
|---|---|---|
| `rule-88-widened-to-all-office-clients-is-high` | FW-CHG-18877 (2022) opened rule #88 from the Finance clients to all office clients "until FSSO is live" | `review`, high, `widens` |
| `rule-88-narrowed-to-finance-is-low` | After SEC-INC-48213, rule #88 back to the Finance clients | `acceptable`, low |
| `usage-unreadable-fails-closed` | The same narrowing while the traffic log was unreadable | `unknown`, high, `usage_unknown` |
