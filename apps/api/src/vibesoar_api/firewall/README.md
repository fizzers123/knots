# Firewall policy module (`vibesoar_api.firewall`, VS-023)

Rulebase import with hit counts and provenance, orphan detection, path analysis, change
requests with a risk check, four-eyes approval, push and verify through the connector,
and recertification campaigns per business owner.

## Routes (all under `/api/v1/firewall`)

Models are in `vibesoar_contracts.firewall`, routes in `vibesoar_contracts.routes` (tag `firewall`).

| Operation | Route | Who | Notes |
|---|---|---|---|
| `listFirewallRules` | `GET /rules` | reading roles | Rules visible to the caller, with provenance and open FW-CHG/FW-RCT tickets |
| `getFirewallRule` | `GET /rules/{ruleId}` | reading roles | 404 when unknown or hidden |
| `importFirewallRulebase` | `POST /rulebase/import` | analyst in `network-security` | Rules, zones, hit counts, 90-day hits, provenance; FW-RCT per orphan |
| `analyseFirewallPath` | `GET /paths?sourceZoneId&destinationZoneId&port[&sourceIp&destinationIp]` | reading roles | First enabled match decides, otherwise implicit deny |
| `previewFirewallChange` | `POST /changes/preview` | worker of the source ticket | What the proposal would do: rule as proposed, reference risk check, paths before and after, touched rules with provenance. Creates, queues and writes nothing (FT-010) |
| `createFirewallChange` | `POST /changes` | worker of the source ticket | Creates the `firewall_change` ticket (201) |
| `getFirewallChange` | `GET /changes/{ticketId}` | readers of the ticket | Proposal, risk check, push, verification; `cid` reads audited |
| `pushFirewallChange` | `POST /changes/{ticketId}/push` | owner group, `analyst_l2`+ | `{"dryRun": true}` previews; a real push needs `{"confirm": true}` and a step-up |
| `verifyFirewallChange` | `POST /changes/{ticketId}/verify` | owner group | Reads the rule back, probes flows, closes the ticket |
| `createRecertificationCampaign` | `POST /recertification-campaigns` | analyst in `network-security` | One FW-RCT per business owner (201) |
| `applyRecertification` | `POST /recertifications/{ticketId}/apply` | owner group | After the owner approved: next review one year ahead |

"Reading roles" are every role except `platform_admin` alone. "Readers of the ticket" follow `getTicket` (`tickets.service.require_readable`): since GP-009 that includes every SOC role (`analyst_l1`, `analyst_l2`, `incident_responder`, `soc_lead`) for every FW-REQ, FW-CHG and FW-RCT, read only (`vibesoar_policy.engine.TYPE_READ_RULES`), so the open tickets of `listFirewallRules`/`getFirewallRule`, `getFirewallChange` and the rule's provenance approvals are shown to them without an incident trail. Push, verify, import, campaigns and `applyRecertification` stay with the owner group (`ticket.update`); no code here changed. Errors are `ErrorResponse`;
`403` carries `details.reason`, `422` carries `details.field` (and `reason`), a failing
firewall answers `503 connector_unavailable` or `409 conflict` (`connector_refused`).

## Where the data lives

- **Rules** are entities `firewall_rule:<firewall>-<policy id>` (for example
  `firewall_rule:fw-zh-01-88`). `attributes.policy` holds the normalized rule
  (`RuleSnapshot`: zones, address objects with networks, services, ports, action,
  enabled); `hitCount`, `hits90d`, `lastHit`, `service` and `comments` sit next to it.
  Edges: rule `located_in` source zone, rule `allowed_by` destination zone.
- **Provenance** (`provenance` table) is taken from the firewall on the first import and
  owned by KNOTS afterwards. A request ticket, owner or group that KNOTS does not
  know is not recorded; a rule without request ticket is **orphaned** and gets one
  `rule_recertification` ticket (FW-RCT) for its technical owner group. Next review:
  creation date plus one year.
- **Records** are the module's part of a ticket about a rule: entity
  `<rule id>~<ticket id>` (`ChangeRecord` or `RecertificationRecord` as attributes, with
  the ticket's classification) plus a provenance row whose request ticket is that ticket
  and whose business owner is the rule's owner. That row makes the rule owner the data
  owner of the ticket for the four-eyes engine, without any change to the ticket module.

## Change requests (FW-CHG)

1. `POST /changes` with `sourceTicketId` (the incident), `ruleId`, `kind` (`narrow`,
   `modify` or `disable`), `reasonMd` and for a narrowing or a modification new
   `sourceAddresses`, `destinationAddresses` or `services`. A narrowing must lie inside
   what the rule allows today (`422 not_narrowing`); a modification (FT-010) may widen the
   rule, names only services KNOTS knows the ports of (or `ALL`, `422 unknown_service`)
   and is high risk by kind. Either must change something (`422 no_change`). An address
   object that keeps the name of one of the rule's own with another network is refused
   (`422 address_object_renamed`, FT-090): the push sends objects by name and never
   re-pushes one the rule has, so the firewall would keep the old network; the push
   refuses such a record too (`409 address_object_conflict`). The caller
   must work the source ticket (`ticket.update`). The web's "remove" is `disable`
   (reversible; deleted after recertification).
2. The ticket is created through the ticket rules: type `firewall_change`, child of the
   incident (`parentId`), requester and creator the caller, assigned to the rule's
   technical owner group, never classified below the incident. It links to the incident
   and to the request that created the rule (`linkedTicketIds`, `requestTicketId`).
3. **Risk assessment** by KNOTS Simple Firewall Rule Management (SM-011, see below): the
   proposal measures the usage of the rule over 90 days from the traffic log and the
   flows the change would deny, then *requests* the assessment. The record shows
   "Assessment pending" and `risk.riskClass` is `high` until the worker has decided it,
   usually within seconds. An unreadable traffic log never blocks the proposal but sets
   `usage.complete = false`, and the assessment is `unknown`/`high` (fail closed).
4. The firewall team submits the ticket (`waiting_for_approval`) through
   `transitionTicket`; approvals go through `decideTicket`. VS-011 requires the rule's
   business owner, then an approver of the owner group. **The requester and the creator
   can never decide** (`403 self_approval`), even holding the approver role.
5. **Push** (`approved` only): re-checks that the approvals are complete and independent,
   rejects any approver as implementer (`approver_cannot_implement`), needs a step-up
   younger than 5 minutes and `confirm: true`. Steps: `firewall.push_object` for new
   address objects, then `firewall.update_policy`. Every call goes through the SDK
   runner (timeout, circuit breaker, redaction) with a stable idempotency key per step,
   so a retry never acts twice. Each attempt is one `action_runs` row
   (`requested_by` the pusher, `approved_by` the last approver). Success moves the
   ticket to `implemented`; a failure is recorded and the ticket stays `approved`.
6. **Verify** (`implemented` only): reads the policy back, checks it equals the proposal,
   probes that the sources the risk check listed are no longer matched and that each new
   source still is, and refreshes the rule in the graph. Passed closes the ticket.

## Masked times (AN-107)

`getFirewallChange` (and the change in `pushFirewallChange` and `verifyFirewallChange`) names what it replaced in `maskedFields` (NFR-07, `vibesoar_contracts.masked`): `reasonMd` (the marker) on a `cid` change without `cid.reveal`. Where the ticket's `updatedAt` or `closedAt` is masked for the caller (`vibesoar_policy.masks_dates` on `tickets.service.masked_for`), `changes.without_times` also withholds `push.pushedAt` and `verification.verifiedAt` (`null`, named): the push moves the ticket to `implemented` and a passed verification closes it in the same instant. The caller's own push or verification keeps its time (their own act). The assessment goes as a whole (`assessment` named): its decision time is a system note's, and a decided `Decision` always carries it; `risk` stays. A cleared reader's answer only gains `maskedFields: []` (`tests/firewall/test_masked_change_times.py`).

## Records and the next review in the graph (AN-109)

The graph's routes mask the firewall's records like their tickets (`record_masking.py`, called by the entities module; NFR-07):

- **Change record** (`getEntity` and `getEntityNeighbourhood` on `<rule>~<fw-chg>`, read by `ChangeAssessmentPanel` and the drawer): exactly what `getFirewallChange` masks for the same reader, decided by `changes.to_model` (no second rule), named in the entity's `maskedFields` as `attributes.` plus the change's name (`attributes.reasonMd` keeps the marker; `attributes.push.pushedAt`, `attributes.verification.verifiedAt` and `attributes.assessment` are `null`).
- **Recertification record** (`<rule>~<fw-rct>`): `attributes.appliedAt` is withheld where the ticket's dates are masked (`masks_dates`): applying moves it to `implemented` in the same instant.
- **A rule's provenance** (`getEntityProvenance`): `nextReviewAt` is withheld (`maskedFields: ["nextReviewAt"]`) where an applied recertification set it (`appliedAt + REVIEW_INTERVAL`) and that recertification's dates are masked for the caller. No reader needs it from there for their own work: the campaign reads the stored value, and whoever applies a recertification gets the next review in that answer.
- The ticket is read under the caller's row level security, so a ticket reclassified after its record was written is masked by what it is now. A record whose ticket does not load, or that does not validate, masks every one of these attributes it holds (fail closed). Every referenced ticket is loaded once per answer, in one batch.
- A `cid` change whose record is shown unmasked leaves one read audit (`tickets.service.audit_reads`, as `search`).
- A cleared reader gets the stored attributes unchanged and `maskedFields: []`.

Tests: `tests/firewall/test_masked_change_record.py`, `test_masked_recertification_record.py`, `test_masked_provenance_reason.py`.

## The rule answers' provenance (AN-113)

`listFirewallRules`, `getFirewallRule` and the change preview's touched rules mask a rule's provenance exactly as `getEntityProvenance` does, named in `RuleProvenance.maskedFields` (`preview.rule_provenances`, NFR-07):

- `reason` keeps the marker where the request ticket masks its `descriptionMd` for the caller, or does not load for them (fail closed; `entities.masking.reason_masked`). An empty reason and an orphaned rule's reason stay as they are.
- `nextReviewAt` is withheld (`null`) where an applied recertification whose dates are masked for the caller set it (`record_masking.masked_next_reviews`).
- Every answer loads the request tickets in one batch and the recertifications behind the next reviews in one more, under the caller's row level security, so its statements do not grow with the number of rules.
- A cleared reader's answer only gains `maskedFields: []`.

Tests: `tests/firewall/test_masked_rule_provenance.py` (the three answers for the readers without need to know and the cleared one, fail closed, the same statements for one rule and five).

Still unmasked: the recertification selection's `review_due` finding (`FirewallRule.recertification`) carries the next review's date in its `fields.nextReviewAt`. No read audit is written for a `cid` request ticket whose reason a rule answer shows unmasked; `getEntityProvenance` writes none either.

## Preview (FT-010)

`POST /changes/preview` takes the body of `createFirewallChange` and the same checks and
authorization (the worker of the source ticket, the rule visible to the caller). It answers
`FirewallChangePreview` and changes nothing: no ticket, record, decision, job or event, so
no audit record or activity entry either (it is a read; no sensitive data is read).

- `proposed`: `changes.proposed_rule`, the rule the proposal would create.
- `risk`: `risk.assess`, KNOTS' reference check (widening, shadowing, overlap and
  conflicts with the other visible rules of the same firewall, and the traffic log's
  usage over 90 days). The binding assessment stays the decision flow's, requested on
  submit; the web labels the preview as the reference check. An unreadable traffic log
  gives `usage.complete = false` and `high`, never an error.
- `paths`: for each source network of today and of the proposal (at most five each), a
  probe from its representative host to the first destination on the first port
  (443 when the rule matches every port), analysed with today's rule and the proposed
  one (`before`, `after`, `kept`).
- `touchedRules`: the changed rule first, then every rule a finding or a probe names,
  each with its provenance (request ticket, owner, team, reason, next review) or
  `orphaned`.

## KNOTS Simple Firewall Rule Management (SM-011)

The decision logic lives in two decision flows ([ADR 0016](../../../../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)),
which customers change through the flow life cycle; this module is the plumbing
(`assessment.py`).

- **Change risk** (`firewall_change_risk`, `capabilities/firewall_policy/decide-firewall-change-risk.ipynb`, flow `simple-firewall-risk`,
  fail closed). `propose` writes a pending row in `decisions` about `ticket:<FW-CHG id>`
  with the context KNOTS builds (`ruleId`, `firewallId`, `kind`, `current`, `proposed`,
  `usage` as counts: never a client address) and queues `vibesoar.firewall.assess_changes`.
  The worker runs the PROD flow, which reads the rule base through
  `knots.lookup_rulebase`, and puts the result on the change record: `assessment` (the
  contract `Decision`, with the flow version or the fallback reason) and `risk` (risk
  class and the findings `RiskFindingKind` can name). Without a promoted flow, or when its
  run fails, the change is `unknown` with risk `high`. One `firewall.change_assessed`
  event per assessment: a system note and an audit record. `risk.py` stays as the
  reference logic: the usage measurement runs here, and `tests/firewall/test_simple.py`
  proves that the shipped flow decides like `risk.assess`.
- **Recertification selection** (`firewall_recertification`, `capabilities/firewall_policy/decide-firewall-recertification.ipynb`, flow `simple-firewall-recert`,
  KNOTS default). After an import the module queues `vibesoar.firewall.select_rules`
  (`force`); the worker also asks about every rule at least daily. Each rule gets
  `recertificationSelection` (orphaned, unused, any to any, owner left, review due). A
  campaign takes the rules whose review is due **and** the rules the newest selection
  chose or could not judge, and lists why. A selection never removes a due rule.
- **The assessment informs, it never approves.** The four-eyes rules of FW-CHG and FW-RCT
  are unchanged: an `acceptable` change still needs the rule owner and an approver of
  the owner group, and the requester can never decide.
- The web shows the assessment on the FW-CHG work item and both decisions in the rule's
  entity drawer (`apps/web/src/firewall/`).

## Recertification (FW-RCT)

`POST /recertification-campaigns` with `dueBefore` (and optional `ownerIds`) groups the
due rules with a request ticket by business owner and opens one ticket per owner, skipping
rules that already have an open recertification. Only that owner can approve it (data
owner step), never whoever opened the campaign. `apply` then moves `nextReviewAt` one year
ahead and marks the ticket `implemented`. Orphaned rules have no owner, so their FW-RCT
cannot be approved until one is recorded (deny by default).

## Events

Exactly one outbox event per mutation, consumed by the activity and audit writers:

| Mutation | Event |
|---|---|
| propose | `ticket.created` (from the ticket module) |
| assessment decided (worker) | `firewall.change_assessed` (actor KNOTS) |
| push | `firewall.change_pushed` or `firewall.change_push_failed` (`audit.outcome = failure`) |
| verify | `firewall.change_verified` or `firewall.change_verification_failed` |
| apply recertification | `firewall.recertification_applied` |
| import | `firewall.rulebase_imported` (about no ticket: audit record only), plus the graph's `entity.*` events and one `ticket.created` per new FW-RCT |
| campaign | one `ticket.created` per FW-RCT |

Firewall events carry `ticketId`, `verb`, `object`, `via` (`firewall-policy`),
`entityRef` (the rule), `actionRunId` and state changes; never addresses of clients or
free text.

## Wiring

The gateway (`gateway.FirewallGateway`) wraps a `ConnectorRegistry`. The process registers
its firewall connector with `vibesoar_api.firewall.configure(registry)`; without one the
routes that need the firewall answer `503`. Tests override `get_firewall_gateway`.

## Gold (NB-042)

`gateway.inventory()` (the rulebase import) reads the rulebase either from the firewall
(`legacy`, today and the default) or from `firewall_policy`'s Gold (`gold`). The latest
`capability_switches` row of `firewall_policy` decides (`vibesoar_api.notebooks.switch`):
a switch to `gold` needs a passing equivalence run of another platform admin within 24
hours, and `legacy` is the rollback at any time. `get_firewall_gateway()` builds the gateway
with `StoredGold` (a short session of its own); a gateway built without one (`gold=None`)
never reads the switch.

| | `legacy` | `gold` |
| --- | --- | --- |
| Rules and zones | `fetch_inventory()` of the firewall, now | `gold_records` of `firewall_policy`, system scope, typed reader |
| Which items | the read's | the latest read in Gold (`rulebase_reads.observedAt`): a rule or zone whose `seenAt` is older left the firewall |
| Order | the read's | the read's (`position`) |
| Rejected | items `parse_policy` or `FortiGateZone` refuse | the read's `rejected` (Silver rejected them) |
| Empty read (no rules, no zones) | an empty `Inventory` | an empty `Inventory`: every read is a `silver.inventory_reads` record, empty ones too, so Gold's latest read holds nothing |
| Firewall down | `503 connector_unavailable` | `503 connector_unavailable` once the scheduled read is degraded (`vibesoar_db.scheduled_reads.read_degraded`: no successful read yet, the latest failed, or the last success older than three intervals); schema rejects stay `rejected`, not a degradation |
| Gold unreadable | — | `503 connector_unavailable` (retryable) |

Gold is made by `capabilities/firewall_policy/gold.ipynb` from `silver.inventory` and
`silver.inventory_reads` of `fortigate` (`silver-fortigate.ipynb`, scheduled every 15
minutes; the schedule sends nothing while every consumer is `legacy`, NB-041's gate). Each Gold rule carries the inventory item's
display name, the FortiOS interface and firewall names as sent, the provenance as the
firewall reported it (with `createdAt`, from which the first import dates the next
review) and its place in the read; the gateway rebuilds `InventoryPolicy` and
`FortiGateZone` from it field for field. `apps/api/tests/firewall/test_gold_equivalence.py`
proves the `Inventory` identical on the demo world (also with malformed items, a rule
removed between two reads, a mixed-case firewall name, an empty first read, an empty read
after a full one and a full one after an empty one, and a degraded read) and runs every HTTP test of this
module again with `gold`. The equivalence run's consumer is `firewall-inventory`
(`vibesoar_worker.capability_data.firewall`).

Freshness: with `gold` the import shows the last scheduled read (at most 15 minutes old
when the schedule runs), not the firewall at the moment of the click; hit counts and the
rulebase lag by that much.

## Contract change needed

1. ~~Routes and models~~: done, `vibesoar_contracts.firewall` and the ten routes.
2. ~~FortiGate mock~~: done, the mock has `firewall.update_policy` and reports a
   network's address as `push_object` target; the tests use the stock mock.
3. ~~API dependency~~: done, `vibesoar_api.demo` registers the mock FortiGate at start-up
   when `VIBESOAR_DEMO_CONNECTORS=mock`.
4. **Ticket links and data owner**: tickets have only `parentId`. A `ticket_links` table
   (or `relatedTicketIds`) and a stored data owner per ticket would replace the record
   entities' provenance rows.
5. **Firewall decisions in the contract** (SM-011): done in FT-010.
   `FirewallChange.assessment` is the change record's `Decision`,
   `FirewallRule.recertification` the rule's `recertificationSelection` (validated; a
   malformed one is `null`), and `RiskFindingKind` names `widens`, `rulebase_unknown` and
   `input_incomplete`. The worker's projection still copies only the findings it has
   English texts for into `risk` (`vibesoar_worker.firewall_decisions.projection`); the
   web shows the flow's findings from `assessment`.
6. **New rules (FT-010)**: a new rule is a firewall request (FW-REQ) through the staff
   portal's `createFirewallRequest`; it has no parent link to the ticket it came from
   (the justification names it) and no push or verify: the connector has no
   `firewall.create_policy`. Both would be contract changes.
