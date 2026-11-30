# KNOTS Simple Detection (`simple-detection`)

The decision flow of KNOTS Simple Detection ([ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)): stage `detect`, decision point `detection_rules`. Sigma-style rules over the events of the products KNOTS reads, used when the step provider of (detection, detect) is `builtin`. Each rule that fires on an event becomes a detection; KNOTS turns it into an alert (category `detection`) and deduplicates, correlates and routes it like any other alert.

| Rule | Fires on | Level | Story |
|---|---|---|---|
| `vs-builtin-0001` | an archiver (7-Zip) writes an executable without propagating Mark-of-the-Web (CVE-2025-0411) | high | SEC-INC-48213: `Rechnung_2026-10.zip` opened with 7-Zip 24.07 |
| `vs-builtin-0002` | a process other than the browser reads the browser's saved passwords or cookies | high | SEC-INC-48213: the stealer reads Edge's `Login Data` |
| `vs-builtin-0003` | Entra ID scores a sign-in high risk, or reports leaked credentials | medium | SEC-INC-48213: the attacker's sign-in as jmeier |

## What the flow sees and what it can change

- **Input:** one item per event of the log sources KNOTS sends (`VIBESOAR_DETECTION_RULE_SOURCES`, by default the sources of the shipped rules: `defender-endpoint/device_event` and `entra-id/risk_detection`). The subject is `signal:<connector>:<event id>`; the context has `sourceId`, `kind`, `eventId`, `occurredAt`, `entityRefs` and the product's `payload`.
- **Output:** `knots.emit_detection(rule id, {severity, title, entityRefs, techniques})`, at most one per rule and event, and at most `max_detections_per_item` per event.
- **What stays in KNOTS:** which events the flow sees, the alert id (`<rule>:<connector>:<event id>`), the event time, correlation and routing, and the entities: a detection may name only entities of its own event (others are dropped). A rule of the KNOTS default keeps its routing capability (`vs-builtin-0003` routes as identity); a new rule routes as detection.
- **No network, no secrets, no actions.** A detection is a record; what happens next (an incident, a playbook) is policy.

## How to change it

The rules are in the notebook's **parameters cell** (`rules`, one map per rule), and the same rules are in `rules/*.yaml` for reading and review. A flow version is its notebook and its test only, so the parameters cell is what runs; a commit that changes only `rules/` is not a new version.

1. **Change a rule or add one:** edit or add a file in `rules/` (the format below), then write the parameters cell from the files (the command formats the notebook with ruff itself):

   ```
   uv run python -m vibesoar_worker.detection.flow_rules flows/simple-detection
   ```

   `--check` instead tells whether the cell and the files differ; `uv run vs-lint check flows/simple-detection` says the same (rule KL-30), and also refuses a rule without a level, an ATT&CK technique tag or a scenario (KL-26 to KL-28). A rule for a log source KNOTS does not send yet also needs `VIBESOAR_DETECTION_RULE_SOURCES` (KNOTS configuration, for example `["defender-endpoint/device_event", "entra-id/risk_detection", "entra-id/sign_in"]`).
2. **Switch a rule off** without deleting it: add its id to `disabled_rules`.
3. **Test it:** extend `test_flow.py` (every line of the notebook must stay covered: `make flow-test NAME=simple-detection`) and add a scenario per new rule in `scenarios/`: one event of the story it must fire on, and a near miss it must stay quiet on (`ruleIds`, `noDetections`). `make flows-scenarios` runs them.
4. **Commit, deploy to TEST, run the scenarios and a shadow run, and have another platform admin promote it** ([flows/README.md](../README.md), steps 6 to 8). The shadow diff compares detections by rule and severity. After the promotion the canary `flow-simple-detection` checks that the PROD version, not the KNOTS default, decides a canary 7-Zip extraction.

### The rule format (the Sigma subset)

```yaml
title: Browser credential store read by a non-browser process
id: vs-builtin-0002              # lower case, digits, - and _; the alert id carries it
level: high                      # informational, low, medium, high, critical
logsource: {product: defender-endpoint, category: device_event}   # connector id, event kind
detection:
  selection:
    actionType: SensitiveFileRead
    fileName: [Login Data, Cookies]          # a list matches any value
  filter_browser:
    initiatingProcessFileName: [msedge.exe, chrome.exe]
  condition: selection and not filter_browser
tags: [attack.credential_access, attack.t1555.003]   # attack.tNNNN become the techniques
```

Selections are maps (all fields must match) or lists of maps (any must match). Fields are payload keys, dotted for nested objects. Modifiers `contains`, `startswith`, `endswith`, `all` (`field|endswith: [.exe, .dll]`). Strings compare without case; `null` matches a missing field; numbers and flags compare exactly. Conditions: selection names, `and`, `or`, `not`, parentheses, `1 of <pattern>`, `all of <pattern>` (`*` matches any characters) and `them`. Regular expressions are not supported on purpose: a rule always runs in linear time, so no event can stall the batch (no ReDoS). A broken rule fails the unit test, and in PROD it fails the run before any event is decided: the batch is held and retried, then the KNOTS default decides.

## Without a promoted flow: the KNOTS default

Without an enabled flow in PROD, or when its run fails three times, the **KNOTS default** decides: the same three rules, packaged with the worker (`apps/worker/src/vibesoar_worker/detection/rules/`). The incident's description says who decided: "Decided by: KNOTS Simple Detection, flow `simple-detection` v2" or "the KNOTS default (`no_flow`)". The worker's tests check that the flow's parameters cell, `rules/*.yaml` and the packaged rules are the same rules, so the default and the shipped flow agree until a customer changes the flow.

## Scenarios

| Scenario | Fires | Near miss (stays quiet) |
|---|---|---|
| `archive-motw-bypass` | `vs-builtin-0001` on `mde-evt-00001` of SEC-INC-48213 | the patched 7-Zip 24.09 propagates the stream |
| `browser-credential-read` | `vs-builtin-0002` on `mde-evt-00003` | Edge reads its own `Login Data` |
| `risky-sign-in` | `vs-builtin-0003` on `entra-signin-00001` | a medium-risk sign-in with unfamiliar features only |

The story payloads are KNOTS' own context of the demo's events (a worker test compares them with the mock world's SEC-INC-48213).
