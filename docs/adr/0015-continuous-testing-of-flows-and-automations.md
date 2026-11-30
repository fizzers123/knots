# ADR 0015: Continuous testing of flows and automations

- Status: accepted
- Date: 2026-10-31
- Decided in: `docs/history/live/LIVE_BACKLOG.md`, decisions L7 to L11 (and L12 for the `testing` tag)
- Implemented in: LV-001 (contracts, migration 0014, policy), LV-012 (scenario tests, shadow runs, promotion gate), LV-013 (canaries, test data, rollback), LV-021 (UI), LV-030 (end to end and security review)
- Amends: ADR 0011 (promotion gate, rollback of a degraded version)

## Context

Flows (ADR 0011) and automations change while the product runs. Platform admins write flows; SOC leads switch automations on. Today a flow version reaches PROD with a passing unit test at 100 % line coverage and a second admin's review. Coverage proves that every line ran on synthetic data. It does not prove that the change has the intended **effect**: that a Defender alert still becomes an incident with the right priority and team, that its context sections fill, and that the right automation fires.

Many SOAR platforms test the content their customers write as an afterthought: a "test" button that runs one playbook once. Each integration change is then a risk, so changes are slow and batched. A bank's change management (and FINMA's expectations on ICT change and operational resilience) wants evidence that a change was tested for its effects before it went live, and that a failure in production is detected and reversed quickly.

## Decision

Four levels of tests, all automated. Reports carry IDs, statuses, counts, durations, expectation IDs and **field names, never values** (NFR-07).

### 1. Unit test (exists)

`flows/<name>/test_flow.py`, 100 % line coverage, run at every sync and in CI (ADR 0011).

### 2. Scenario test: effects in an isolated TEST tenant

- A scenario (`FlowScenario`) is YAML next to the flow (`flows/<name>/scenarios/*.yaml`), or next to an automation rule. Automation rules get scenario tests like flows.
- **Inputs:** raw product events (product, kind, a payload file next to the scenario, an offset).
- **Expectations:** signals (kind, severity, entity refs, title pattern, count), a work item (type, priority, team, tags, or "none"), context sections that must be `ok`, and automation runs (rule, outcome, always as a dry run).
- The runner creates an isolated **TEST tenant** of the mock world (ADR 0014), injects the inputs, runs the version's TEST pipeline against it and checks the expectations. The result is a `ScenarioRun` for exactly that commit and that scenario content (its SHA-256).
- A failure names the expectation ID, a reason (`missing`, `unexpected`, `mismatch`, `timeout`) and, for a mismatch, the field names. It never names what the value was.
- CI runs every flow's scenarios on every merge to `main` (job `flows:scenarios`, environment `CI`), against an ephemeral compose stack with `mock-world`.

### 3. Shadow run: the candidate on real traffic, without effects

- While a version is `in_test`, the next PROD batches of its source are also given to the candidate in the flow sandbox. Its output is compared **record by record** with the PROD version's output and then dropped.
- A `ShadowRun` stores counts only: `same`, `changed`, `new` (only the candidate emitted it), `missing` (only PROD emitted it), and for changed records the **names** of the changed fields with a count each (for example `changed: severity, 2`). No value, sample or record leaves the sandbox.
- The candidate writes nothing: no signal, no work item, no entity, no context section.

### 4. Canary: an end-to-end check in PROD

- A **canary** injects a synthetic event into PROD's mock world every 15 minutes and right after every promotion or rollback, and checks the whole path: event injected, signal stored, work item correlated (tagged `testing`, in `knots-canary`), context sections, automation dry run, closed. Each run is a `CanaryRun` with its steps, statuses and durations, and is audited.
- Canary data lives only in a **reserved namespace**: IP addresses `198.51.100.250` to `198.51.100.254`, domains `canary-*.example`, and keys starting with `canary-` for every other entity (`device:canary-ws-01`).
- Canary work items carry the system tag **`testing`**. They belong to the system team `knots-canary` (no members), are closed automatically, and count in **no** SLA, metric, reporting obligation, notification, analyst queue, home page or business count of the sources dashboard. Auditors still find them with `includeTesting=true`, tagged.
- **An automation never runs a real action for a `testing` item or a `testing` signal, only the dry run.**

### The promotion gate

Promotion of a flow version to PROD needs all of these (`vibesoar_policy.promotion_allowed`, shown as the `PromotionGate` checklist with its evidence on the promote page):

| Check | Passes when |
| --- | --- |
| `unit_test` | a passing test report at 100 % coverage (unchanged) |
| `test_run` | the version is in TEST with the hashes the promoter confirmed, and its last TEST pipeline run was clean (unchanged) |
| `scenarios` | the version has at least one scenario, and the **last finished TEST run of every scenario, for this commit and this scenario content, passed**. A later failure overrides an earlier pass; a CI run alone does not count |
| `shadow` | completed shadow runs of this version against the version PROD runs now add up to **at least N batches** (default 3), counting only the runs the promoter confirmed having reviewed (`FlowPromote.reviewedShadowRunIds`). Waived for a flow's first promotion, when PROD has nothing to compare with |
| `four_eyes` | the caller is a platform admin other than the author, any contributor since the version in PROD, and the deployer (unchanged) |

A refusal answers 409 `conflict` with the failing check's reason and the gate in `details`, so the page names the scenario that failed.

### Degraded versions and rollback

- A canary that fails after a promotion marks the version **`degraded`**. A degraded version is still the version PROD runs (there is never a gap), and it records the failing canary run.
- **Rollback** returns PROD to the previous PROD version: the most recent retired version that ran in PROD and never failed a canary. It is one click by **any platform admin**, without a second person, because it goes back to what was approved before; the original promotion and its four-eyes approval stay recorded, and the version records who restored it. It is audited (`flow.rolled_back`) and followed by a canary run.
- Rollback is offered only for a **degraded** version. Any other change to PROD, including going back to an older commit while PROD is healthy, is a deploy to TEST and a four-eyes promotion as before (ADR 0011). One admin can therefore undo a change only when a canary shows it is broken.

## Trust model

**What a scenario may inject.** A scenario injects raw product events only, into a TEST tenant only, through the mock world's admin API (its own token, never a connector token). Payloads are files next to the scenario in the flow repository (path pattern `payloads/<name>.json`, no `..`), reviewed with the flow. An expectation may only name field names and values that come from the scenario's own input, so a failure message cannot carry anything from PROD. A scenario cannot reach PROD data, PROD tenants or real connectors.

**Where the TEST tenant ends.** A TEST tenant is a separate copy of the mock world, created per run and discarded after it. The TEST pipeline writes its signals, correlation and enrichment into a scratch store (a scratch schema or in-memory stores), never into PROD tables; a test checks the PROD row counts. Automations in a scenario run only as dry runs. The only PROD write of a scenario run is its own `ScenarioRun` row (ids, statuses, field names). The same holds for shadow runs: the candidate's output is compared and dropped inside the sandbox, and only the counts and field names of the `ShadowRun` are stored.

**Why canaries cannot act.** Canary events go through PROD on purpose, so the safeguards are in PROD:

- a signal is `testing` only when **every** entity it names is in the canary namespace. A real alert that mentions a canary IP stays a real alert, so nobody can hide an incident by planting a canary address in it;
- a `testing` signal correlates only with `testing` work items and a real one only with real ones, so test data never lands in a real case and a canary never absorbs a real alert;
- KNOTS alone sets the `testing` tag. No person can add or remove it (policy and database), so nobody can hide a real incident by tagging it;
- an automation on a `testing` item or signal runs as a dry run, whatever the rule says (`vibesoar_policy.automation_mode`);
- the canary namespace consists of documentation addresses and `.example` domains, so even a mistaken real action would not reach a real system.

## Consequences

- A change to a flow carries evidence of its effects before it reaches PROD (scenarios and a reviewed shadow diff) and is watched after it (canaries). Change management and internal audit can follow each step in the audit trail.
- Flow authors write scenarios as well as unit tests: at least two per shipped flow (a positive story and a negative or edge case) and one per automation rule.
- Promotion waits for N shadow batches, so a quiet source delays promotion. N is configurable; the first promotion of a flow is not delayed.
- Canaries add a small, constant load to PROD and a stream of `testing` work items in `knots-canary`, which every count must leave out. All of them call the same predicates (`vibesoar_policy.testing`) and the same list default (`TicketQuery.excluded_tags`).
- `degraded` is a new version status that UIs and the worker treat like `in_prod`: the degraded version keeps running until it is rolled back.

## Alternatives considered

- **Unit tests only, with a manual check after promotion.** Rejected: it does not test effects, and failures in PROD are found by analysts, late.
- **Replaying PROD records into TEST.** Rejected: it copies client data into a test environment and into failure messages (NFR-07). The shadow run compares in the sandbox and keeps only counts and field names. Still rejected after ADR 0019 (guardrail LG9): a replay of recorded Bronze batches is a shadow run in the sandbox (ADR 0019 section 3.7), never a TEST tenant with PROD data.
- **Automatic rollback on a failing canary.** Rejected for now: a canary can fail for reasons outside the flow (the mock world is down, a dependency is slow). A person decides, with one click, and the decision is audited.
- **Rollback with four-eyes.** Rejected: in a failure, waiting for a second admin prolongs the outage, and going back to an approved version adds no new risk. Rollback is limited to degraded versions for that reason.
- **Canaries with real-looking data.** Rejected: test items must be recognisable by construction (the namespace and the tag), never by a heuristic.
