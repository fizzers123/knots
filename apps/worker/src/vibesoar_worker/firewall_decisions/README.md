# KNOTS Simple Firewall Rule Management in the worker (SM-011)

Two packages, so the decision specs stay light (ADR 0016):

- `vibesoar_worker.firewall` (`decision_spec.py`): the `DecisionSpec`s of
  `firewall_change_risk` (fail closed, no Python default) and `firewall_recertification`
  (KNOTS default: today's selection, orphaned or review due). The catalogs
  (`firewall.change.*`, `firewall.recert.*`) and the synthetic inputs of the TEST
  pipeline. `vibesoar_worker.flows.decisions` imports it in every process, also in the
  scenario child, so it imports only the contracts and the registry.
- `vibesoar_worker.firewall_decisions`: the tasks and the projection below.

## Tasks (queue `decisions`)

| Task | Queued by | Does |
|---|---|---|
| `vibesoar.firewall.assess_changes` | the API, when a change is proposed (queueing lock `firewall-assess-changes`) | Decides the pending `firewall_change_risk` requests with the PROD flow (`DecisionRunner`), then projects them |
| `vibesoar.firewall.select_rules` | the API after a rulebase import, `{"force": true}` | Requests a selection for every rule, decides and projects |
| `vibesoar.firewall.select_rules_periodic` | every 10 minutes | The same for rules not asked about within 24 hours |
| `vibesoar.firewall.project` | every minute | Projects decisions the decision sweep finished |

## Projection (`projection.py`)

- **Change record** (entity `<rule>~<fw-chg id>`): `assessment` is the contract
  `Decision` (pending, then decided or fallback). Once finished, `risk` (the contract
  `RiskAssessment` of `getFirewallChange`) takes its risk class and the findings the
  contract's `RiskFindingKind` can name, with English texts; KNOTS' usage measurement
  stays. One `firewall.change_assessed` ticket event per change: a system note ("KNOTS
  assessed the change risk as medium (review, 1 finding(s)) with KNOTS Simple Firewall
  Rule Management, flow simple-firewall-risk v1 via Firewall policy") and an audit record.
  The payload has ids, statuses, the risk class and the flow version, never addresses.
- **Rule**: `recertificationSelection` is its newest finished selection. A derived copy
  of an audited decision (`decision.recorded`), without an event of its own.

The context of a selection (`selection.py`) is built from the rule entity, its
provenance and the owner's `active` flag. Logs carry counts only.

## Tests

`apps/worker/tests/firewall/` (specs, the KNOTS default, the mapping) and
`apps/worker/tests/firewall_decisions/` (end to end with the shipped flows in the flow
sandbox: PROD decides, fail closed without a flow, the selection, the TEST pipeline on
the synthetic inputs).
