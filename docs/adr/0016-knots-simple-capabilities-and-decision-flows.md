# ADR 0016: KNOTS Simple capabilities and decision flows

- Status: accepted
- Amended by: ADR 0021 (accepted 2026-11-05, `docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md`). Decision flows become their capability's Decide notebooks (`capabilities/<capability>/decide-<point>.ipynb`), otherwise unchanged: points, catalogs, fallbacks and outcome rules stay (NB7)
- Date: 2026-10-31
- Decided in: `docs/history/simple/SIMPLE_BACKLOG.md`, decisions S1 to S7
- Implemented in: SM-001 (names, contracts, SDK, runner, gate, migration 0017, the sample flow), SM-010 to SM-014 and SM-020 (the KNOTS Simple flows), SM-021 (UI), SM-030 (end to end, review)
- Amends: ADR 0011 (new flow stages), ADR 0015 (scenarios, shadow runs and canaries of decision flows)

## Context

Most SOAR platforms are low-code plumbing: they ship connectors, a workflow engine and a canvas, and every customer builds the logic. A bank then owns a large body of untested glue on day one. KNOTS should be usable on day one and still be changed by every customer: each capability ships a **simple version** ("KNOTS Simple UEBA", "KNOTS Simple Firewall Rule Management"), and the part that differs from bank to bank, the **decision logic**, must be changeable without a release.

Until now that logic was Python in the worker and the API: the UEBA weights (`ueba/weights.py`), the firewall change risk (`firewall/risk.py`), the SoD rules of the portal, the Sigma subset of the detection rules, the SLA rule of vulnerabilities. Changing a weight needed a developer and a release. ADR 0011 and ADR 0015 already give flows (notebooks in git) a full life cycle with controls a bank's change management accepts: a unit test at 100 % coverage, scenarios, a TEST pipeline, shadow runs, four-eyes promotion, canaries and rollback. But a flow could only do one step of the data flow.

## Decision

### Names (S1)

The step provider `builtin` of a capability is shown as **KNOTS Simple <capability>**: Simple Detection, Simple Orchestration, Simple Firewall Rule Management, Simple Identity Governance, Simple UEBA, Simple Sandbox. Tracking is always KNOTS. Internal identifiers (`builtin`, `vibesoar_*`) stay. Where a connector does the step, the UI names the product. The names are data (`vibesoar_contracts.decisions.SIMPLE_NAMES`) and i18n keys (`capability.simple.<capability>`).

### Decision flows (S2)

Four new flow stages next to the data stages: `detect` (rules over signals), `score` (a risk score), `assess` (a verdict on a proposal) and `triage` (a verdict on a reported item). A decision flow makes exactly one **decision point** (`DecisionPoint`, `metadata.knots.decisionPoint`), whose shape is fixed in the contracts (`DECISION_POINTS`): capability, stage, the record it emits, the subjects it decides about, the verdicts it may give, and what happens without a flow.

| Stage | Record (`emit_*`) | Points today |
|---|---|---|
| `score` | `ScoreRecord`: subject, score 0 to 100, factors (`name`, `weight`, `value`, `points`), optional verdict | `ueba_user_risk`, `sample_score` |
| `assess` | `AssessmentRecord`: subject, verdict, risk class, findings | `firewall_change_risk`, `firewall_recertification`, `identity_sod`, `identity_jml`, `vulnerability_priority` |
| `triage` | `VerdictRecord`: subject, verdict, findings | `phishing_triage` |
| `detect` | `DetectionRecord`: rule id, subject (the input item), severity, title, entity refs, techniques | `detection_rules` |

- **The input is KNOTS'.** The capability builds each item from its own data (`DecisionInput`: the subject and a context, at most 64 KiB) and requests the decision. The flow sees nothing else apart from the bounded, read-only, run-scoped lookups of ADR 0011, plus two new ones: `lookup_rulebase` (the rules of a firewall the batch names) and `lookup_entitlements` (the groups and applications of a user the batch names).
- **No network, no secrets, no actions**, as for every flow. The platform acts on the records under policy: a playbook, a four-eyes gate, a queue.
- **Strict records.** Every record is validated against its contract model in strict mode (no coercion, no unknown field), then against the point (record kind, subject kind, verdicts) and the capability's catalog. Failures name schema paths (`factors.0.name`), never values.
- **No free text from a flow in findings or factors.** A finding is a `kind` and a `messageKey` from the capability's catalog plus at most ten typed `fields` (flags, numbers, short texts without control characters or angle brackets); the UI renders the key through the i18n catalog as plain text. We chose this over sanitised short texts because: findings are what an approver relies on, so they must be stable and auditable; a key is translatable (NFR-14, German, French, Italian), a flow's text is not; a catalog cannot be used for social engineering in an approval screen; and logs stay free of values. The catalog lives with the capability (the worker's `DecisionSpec`, registered by the S1 issues), not in the flow, so a flow cannot widen it. **Detection titles are the exception**: they become signal titles, which source flows already emit as plain text (ADR 0011); they are cleaned the same way.
- **Explainable** (S6). A score's factors must add up to it (within 1 point) and each adds at most its weight. Every stored decision carries the `DecisionRef` (flow, version, commit) that produced it, or the reason it fell back.

### One life cycle (S3)

A decision flow is a flow: sync, unit test at 100 %, deploy to TEST, the TEST pipeline, scenarios, shadow runs, four-eyes promotion, enable, canaries, rollback. What differs:

- **One flow per decision point** (LR-3): the sync refuses a second flow for a point (409 `decision_flow_exists`), enable and promote refuse while another flow of the point is enabled or in PROD; two enabled PROD flows for one point (a hand-made database) run neither.
- **TEST pipeline:** the point's registered synthetic inputs and synthetic lookups (`DecisionSpec.synthetic_inputs`, `synthetic_lookups`), never a PROD subject.
- **Scenarios** have `decisionInputs` (a subject and a context payload), an optional `lookupsRef` (synthetic lookups) and `expect.decisions` (status, verdict, risk class, score range, finding kinds present and absent, factors that scored, rules that fire or none). They run the version in the sandbox (TEST cap, nothing recorded) through the same resolution as PROD, so a record outside the catalog fails the scenario. At least two scenarios (LR-15), and **at least two different expected outcomes** (`vibesoar_policy.content_tests.MIN_DECISION_OUTCOMES`): a flow that always answers "low" must not pass two "low" scenarios.
- **Shadow runs** compare decisions on verdict, risk class, score bucket (width 10) and finding kinds (for scores: the factors that scored), never on exact scores, field values or messages; detections on rule and severity. The candidate still runs at PROD's cap with no lookups (LR-2), and its output is dropped.
- **Canaries** of decision flows request one decision about a canary subject (`user:canary-sample-{run}`) in PROD, `testing` and bound to the run, and check step `decision_recorded`: decided by the version PROD runs, as the definition expects. A decision of the KNOTS default fails the step and, after a promotion or three scheduled failures, degrades the version (LR-4 rules unchanged). A canary definition is required to promote and enable (LR-3).

### Fail closed (S4)

Without a promoted flow, or when its run fails, KNOTS decides with the capability's Python default (today's code, registered as `DecisionSpec.default`), and the decision says so (`status: fallback`, `fallbackReason`, "assessed by the KNOTS default"). Where a default would be unsafe (`FallbackMode.FAIL_CLOSED`: firewall change risk, SoD, JML, phishing triage) the assessment is `unknown` with risk `high`. A score or detection point without a default ends `failed`. A broken default fails closed too.

**Held batches** (LR-7): a run that fails as a whole keeps its requests `pending` with a backoff and retries them, each on its own after the first failure; only after `VIBESOAR_DECISIONS_MAX_ATTEMPTS` (3) does an item fall back. Requests are claimed with a lease (`attempts`, `not_before`) committed before the run, so a worker that dies loses nothing.

### Asynchronous (S5)

A capability requests a decision (`flows.decisions.request`, a `pending` row) and queues its capability's task (`vibesoar.decisions.<capability>`, one queueing lock per point); the UI shows "Assessment pending" and then the result, usually within seconds. A sweep (`vibesoar.decisions.sweep`, every minute) picks up lost jobs and held batches. The UI never waits for a kernel.

### Customer changes (S7)

Weights, rules and thresholds sit in the flow's parameters cell; the logic in the notebook. A customer changes either in git, and their scenarios prove what the change does; the shadow diff names the fields that change in PROD before promotion (the SM-001 acceptance test lowers the sample's review threshold and sees `changed: verdict`).

### Storage

Migration 0017: `flows.decision_point` (set exactly for decision stages; a decision flow reads no source) and the table `decisions` (one decision per request: point, subject, status, the producing version by value, the fallback reason, the validated record, the input while pending only, attempts and lease, `testing` with its canary run). `app_rw` inserts and reads, updates only the worker's columns and never deletes. Every finished decision writes one `decision.recorded` outbox event (one audit record: ids, statuses and the version, never inputs or record values). No row level security on the table: the capability modules read decisions only for subjects their caller may see, as they read their own records today.

## Consequences

- Every capability is usable on day one with tested defaults, and every bank can change its decisions through the controls of ADR 0011 and ADR 0015, with evidence of the effect before promotion and a canary after it.
- The decision logic moves out of the release cycle, the plumbing stays: the platform still owns the data model, the workflow, the actions, the approvals and the policy. A flow can influence a decision's record, never what happens because of it; that stays policy (for example, an `acceptable` firewall assessment never skips the four-eyes approval of a change).
- Auditors trace every score and assessment to a commit, its author, its promoter and its tests, or to the KNOTS default and the reason.
- Capabilities gain a request/result model and a "pending" state in their UI. A decision request is one more queue round trip (about a second for a kernel start), so capabilities batch where they can.
- Every new decision point is a contract change (`DecisionPoint`, migration value list); the S1 issues use the points SM-001 declared.
- **Residual risks:** a flow decides within what its point allows, so a wrong but valid flow can still mis-score; the countermeasures are the ADR 0015 controls plus the outcome rule for scenarios and the catalog. The `decisions` table has no RLS; its reads must stay inside the capability modules. Decision context is kept only while pending, but a stored record may contain field values (an entity id, a count) visible to whoever may see the subject.

## Alternatives considered

- **Keep the logic in Python, make the constants configurable.** Rejected: only the weights become changeable, not the rules, and configuration has no tests, scenarios or shadow runs.
- **A rule engine or a decision table language (DMN, Rego) per capability.** Rejected for now: a second language next to the flows, with its own tooling and review; notebooks already have the life cycle a bank needs.
- **Free-text explanations from the flow, sanitised and rendered as plain text.** Rejected for findings and factors (see above); kept for detection titles, like signal titles.
- **Synchronous decisions in the API.** Rejected: a kernel start in a request blocks the UI and couples the API to the sandbox; S5 makes decisions queued.
- **Fallback silently.** Rejected: an auditor must see when the KNOTS default, not the promoted flow, decided.
