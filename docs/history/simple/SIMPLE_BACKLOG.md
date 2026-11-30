# KNOTS Simple: every capability ships with a simple version whose logic lives in flows

Fourth backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md` and `LIVE_BACKLOG.md`. The earlier rules still apply. Run state is in `LIVE_PROGRESS.md`, section "Simple wave".

## Why (the user's words, condensed)

Most SOAR tools (Swimlane and the like) are low-code platforms: they ship plumbing, and every customer builds the logic. KNOTS should be a bit more. It ships with a **simple version of every capability**, usable on day one, and each one can be extended and changed.

- **The name:** what we called "lite" or "built in" is now **KNOTS Simple <capability>**. For example: KNOTS Simple UEBA, KNOTS Simple Firewall Rule Management.
- **Where the logic goes:** the decision logic, which changes from customer to customer, moves into **flows**: Jupyter notebooks in git with tests, scenarios, shadow runs, four-eyes and canaries. The plumbing stays in KNOTS: data model, UI, workflow, actions, audit and policy.

## Decisions (defaults)

| # | Decision |
|---|---|
| S1 | **Names.** Each capability's step provider `builtin` is shown as **KNOTS Simple <X>**: Simple Detection, Simple Orchestration (playbooks), Simple Firewall Rule Management, Simple Identity Governance, Simple UEBA, Simple Sandbox. Tracking is always KNOTS. Internal identifiers stay (`builtin`, `vibesoar_*`). Where a connector does the step (Splunk, XSOAR, Tufin, SailPoint, …), the UI names the product instead |
| S2 | **Decision flows.** There are new flow stages next to `ingest`, `normalise`, `enrich`, `correlate` and `route`: `detect` (rules over signals), `score` (risk scores such as UEBA), `assess` (a verdict with findings on a proposal: a firewall change, an access request, a vulnerability's priority), and `triage` (a verdict on a reported item: phishing). A decision flow reads its input batch and read-only lookups, and emits typed records: `emit_detection`, `emit_score`, `emit_assessment`, `emit_verdict`. It still has no network, no secrets and no actions. The platform acts on the records under policy: a playbook, a four-eyes gate, a queue |
| S3 | **Same life cycle as every flow.** A decision flow goes through the unit test at 100 %, at least 2 scenarios, the TEST pipeline, shadow runs, four-eyes promotion, canaries and rollback (ADR 0011, ADR 0015). The shipped defaults are the "KNOTS Simple" flows in `flows/simple-*`, promoted by the demo reset |
| S4 | **Fail closed.** If no decision flow is promoted for a capability, or a run fails, the capability falls back to its built-in Python default where one exists (today's code), and the item shows "assessed by the KNOTS default". Where a fallback would be unsafe (firewall risk, SoD), the assessment is `unknown` and the risk is raised to high, as today |
| S5 | **Asynchronous.** Decisions run in the worker. A firewall change or an access request shows "Assessment pending", then the result, usually within a few seconds. The UI never blocks on a kernel start |
| S6 | **Explainable.** Every assessment and score carries its findings or factors, with the flow version that produced it ("Scored by KNOTS Simple UEBA, flow simple-ueba v3"). Auditors see the version |
| S7 | **Customer changes.** A customer changes the weights, rules or thresholds in the flow's parameters cell, or the logic itself. The scenarios they ship with prove what the change does |

## Waves

| Wave | Issues | Content |
|---|---|---|
| S0 | SM-001 | Names (S1), the decision-flow contract (stages, records), the SDK emit calls, the runner and the gate support for the new stages, ADR 0016 |
| S1 | SM-010 to SM-014, in parallel | KNOTS Simple UEBA, Firewall Rule Management, Identity Governance, Detection, Phishing Triage |
| S2 | SM-020, SM-021 | KNOTS Simple Vulnerability Prioritisation; UI: provenance of every decision, and the "KNOTS Simple" capability page |
| S3 | SM-030 | e2e, demo script additions, security review, final reset |

## Issues

### SM-001 Names, decision-flow contract, SDK and runner (S0)
- **Tasks**
  - [ ] **S1 naming** everywhere a step provider is shown: connectors page, capability overview, the work item header's source, docs and glossary. `UEBA lite` becomes KNOTS Simple UEBA
  - [ ] **Contracts:**
    - `FlowStage` gains `detect`, `score`, `assess`, `triage`;
    - the record models `DetectionRecord`, `ScoreRecord` (subject, score 0 to 100, factors with weights), `AssessmentRecord` (subject kind and id, verdict, risk class, findings) and `VerdictRecord`;
    - `DecisionRef` (flow id, version, commit) on the stored results;
    - `Capability` maps to its decision flow stages.
  - [ ] **SDK:**
    - `knots.emit_detection`, `emit_score`, `emit_assessment`, `emit_verdict`, validated like `emit_signal`;
    - lookups as today (bounded, read only), plus `knots.lookup.rulebase` and `knots.lookup.entitlements` where the S1 issues need them; design them here.
  - [ ] **Runner:** a `DecisionRunner` per stage in the worker, with a queue task per capability, held batches, a timeout and the S4 fallback. Scenario tests and shadow runs support the new stages: the expectations are on decision records, and the shadow diff is on verdict, risk class, score bucket and the finding kinds.
  - [ ] **ADR 0016:** KNOTS Simple capabilities and decision flows
- **Acceptance criteria**
  - [ ] A sample `score` flow runs through the whole life cycle in tests (unit test, scenarios, TEST, shadow, promotion, canary)

### SM-010 KNOTS Simple UEBA (S1)
- Port the VS-025 score (`apps/worker/src/vibesoar_worker/ueba/`: peer groups, factors, `weights.py`) into `flows/simple-ueba` (stage `score`). The weights go in the parameters cell. Peer groups and baselines come through lookups.
- The worker feeds it per user on new activity (signals, access changes) and stores the score with its factors and a `DecisionRef`. The existing UI shows "Scored by KNOTS Simple UEBA vN".
- **Scenarios:**
  - jmeier stays low (14, likely victim);
  - the departing relationship manager's export scores high;
  - HR factors only for HR need-to-know, unchanged.
- The Python default stays as the fallback.

### SM-011 KNOTS Simple Firewall Rule Management (S1)
- Port the change risk check (`apps/api/src/vibesoar_api/firewall/risk.py`: overlap, shadowing, usage over 90 days, fail closed) into `flows/simple-firewall-risk` (stage `assess`). The thresholds are parameters; the rule base and usage come through lookups.
- Add a **recertification selection** flow (`flows/simple-firewall-recert`, stage `assess`). It decides which rules are due for review: orphaned (no request), unused for N days, any-any, owner left. Today's selection becomes the default.
- Changes show "Assessment pending", then the assessment.
- **Scenarios:**
  - rule #88 widened: risk high, with the reason;
  - narrowing: low;
  - usage unreadable: high (fail closed).

### SM-012 KNOTS Simple Identity Governance (S1)
- Move the SoD and entitlement check of access requests (portal, `apps/api/src/vibesoar_api/portal/`, the catalog's SoD rules) into `flows/simple-sod` (stage `assess`). The SoD matrix is data in the flow's parameters.
- Add a **joiner/mover/leaver rule** flow (`flows/simple-jml`, stage `assess`). It proposes the birthright entitlements for a joiner and the removals for a mover or leaver. A person approves; nothing is granted by the flow.
- **Scenarios:**
  - `payments-release` for a payments initiator: an SoD conflict;
  - a leaver: every entitlement listed for removal.

### SM-013 KNOTS Simple Detection (S1)
- Move the built-in detection rules (`apps/worker/src/vibesoar_worker/detection/rules/*.yaml` and `sigma.py`) into `flows/simple-detection` (stage `detect`). The rules are files in the flow folder, and the Sigma subset evaluation is in the notebook.
- Correlation and routing stay in KNOTS for now; the detections become signals of kind `detection`.
- **Scenarios:** each shipped rule fires on its story and stays quiet on a near miss.

### SM-014 KNOTS Simple Phishing Triage (S1)
- `flows/simple-phishing-triage` (stage `triage`) decides a verdict for a reported mail: `malicious`, `suspicious`, `clean` or `unknown`, with findings. It uses the authentication results, the sender's reputation through lookups, URL and attachment indicators, the sandbox verdict when present, and a campaign match with other reports.
- The verdict pre-fills the triage of the security report and can start the low-risk purge playbook only through an automation rule (four-eyes rules unchanged).
- **Scenarios:**
  - the Rechnung ZIP campaign: malicious;
  - a newsletter: clean;
  - a missing authentication result: unknown.

### SM-020 KNOTS Simple Vulnerability Prioritisation (S2)
- `flows/simple-vuln-priority` (stage `assess`): priority and SLA from CVSS, the known-exploited flag, internet exposure, environment and service criticality (inventory lookups). Today's SLA rule in `vibesoar_policy.sla` becomes the fallback.

### SM-021 UI: decision provenance and the capability page (S2)
- Every score, assessment and verdict shows its producer: "KNOTS Simple <X>, flow <id> v<n>". Platform admins get a link to the flow; analysts see plain text.
- Admin → **Capabilities**: each capability with its steps (detect, investigate, act, track). Each step shows its provider (KNOTS Simple X or the connected product), its decision flow with its PROD version and canary health, and how to extend it: a link to the flow and the scenarios.

### SM-030 End to end, review and final run (S3)
- e2e for each Simple capability's visible result. The demo scripts gain a short "KNOTS Simple" section: the same capability, changed by the customer through a flow, tested end to end.
- A security review of the decision flows: lookups, what a flow can influence, fail-closed paths.
- The final reset on the user's stack, and `LIVE_SUMMARY.md` updated.

## Later (ideas, not tonight)
- **KNOTS Simple Threat Intel:** IOC feeds, expiry and matching as a flow.
- **KNOTS Simple Sandbox:** static file triage (hash reputation, file type, macros) as a `triage` flow, before or instead of a sandbox product.
- **KNOTS Simple Case Recommendation:** "Next steps" suggestions as a `recommend` flow.
- **KNOTS Simple Compliance evidence:** control checks as flows over live data.
- A per-customer **flow marketplace:** versioned flow packages with their scenarios, installed through the same gate.
