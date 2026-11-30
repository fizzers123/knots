# Built-in orchestration: playbooks (VS-022)

YAML playbooks, validated by Pydantic (`vibesoar_contracts.playbooks`), run on a ticket
through the action engine (`vibesoar_worker.actions`, VS-016). Every step that changes
something is an action run, so idempotency keys, the approval gate (risk class and
blast-radius limit, NFR-16), four-eyes (NFR-05) and one outbox event per state change apply
to playbooks exactly as to single actions.

```python
from vibesoar_worker.playbooks import PlaybookEngine, PlaybookLibrary

engine = PlaybookEngine(action_service, sessions, PlaybookLibrary.builtin())
preview = await engine.preview(
    "credential-stealer-response", "SEC-INC-48213", inputs, requested_by="rkeller"
)
run = await engine.start(
    "SEC-INC-48213",
    PlaybookStart(playbookId=..., inputs=..., idempotencyKey=...),
    started_by="rkeller",
)
run = await engine.advance(run.ref())  # safe to call any number of times
```

## Playbook format

```yaml
id: credential-stealer-response     # slug
version: 1                          # a run only resumes on the version it started on
title: Credential stealer response
appliesTo: [incident]               # ticket types
inputs:                             # string, string_list, entity_id, entity_ids, integer, boolean
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
steps:
  - id: isolate-device
    type: action                    # any catalog action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
    continueOnFailure: false        # default: a failed action stops the playbook
  - id: other-devices
    type: condition                 # then / otherwise, up to 3 levels deep
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}   # equals, not_equals, in, empty, not_empty
    then: [...]
  - {id: approve-eradication, type: approval, title: Approve eradication, approvals: 1}  # 1 or 2
  - id: patch-task
    type: child_task                # a child ticket for another assignment group
    title: Ask vulnerability management to patch 7-Zip
    ticketType: vulnerability
    assignmentGroupId: vulnerability-management
    priority: high
    taskTitle: "Patch 7-Zip fleet-wide, found via {{ ticket.id }}"
```

- Placeholders are only `{{ inputs.<name> }}`, `{{ config.<name> }}` (the configuration, below)
  and `{{ ticket.id|type|priority|classification|state }}`.
  A string that is exactly one placeholder keeps the JSON type (a list stays a list). Nothing is
  evaluated; unknown placeholders, undeclared inputs and conditions on later steps are refused
  when the file is loaded. Conditions may also read `steps.<earlierStepId>.status`.
- Loading (`load_playbook`, `PlaybookLibrary.from_directory`, `.builtin()`) uses the YAML safe
  loader, refuses anchors and aliases, duplicate keys and files over 256 KiB. Errors name the
  location, never the content. `library.check(catalog)` lists actions no connector offers.
- **The lint (AN-073).** `read_playbook` (which `load_playbook` and the library use) also lints
  the file with `knots.lint` (rules KL-21 to KL-25, catalog `docs/lint-rules.md`), with the
  facts of the connector SDK's action kinds (`ACTION_FACTS`: risk floor, dry run). It refuses
  only what `PlaybookDefinition` refuses; where a lint rule says the same (KL-22, a literal
  `blastRadius`) the refusal ends with the rule and its fix. `library.findings(id)` keeps the
  findings for the promotion gate (AN-071). `lint_playbook(raw, suite)` also checks the
  branches against the response suite (KL-25). KL-32, a destructive step without a dry run,
  is guaranteed by design: `start` refuses a run whose preview is not ready
  (`tests/playbooks/test_lint.py`).
- Inputs are validated strictly (`validate_inputs`); unknown inputs are refused.

Sample playbooks in `library/`: `credential-stealer-response`, `phishing-purge`, `ioc-block`.

## Configuration (FT-031, ADR 0025 S6)

A playbook declares what may be configured and within which bounds, next to its steps; the
values are versioned content, the `response` domain (`config/response/<playbook-id>.yaml`,
owner `soc-leads`, approving role `soc_lead`); code keeps the ceilings.

```yaml
configuration:
  schema:                # a closed JSON Schema subset, checked by a small validator in code
    type: object
    additionalProperties: false
    required: [isolationType, furtherDevicesLimit, approvalFromRisk]
    properties:
      isolationType: {enum: [Full, Selective]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
      approvalFromRisk: {enum: [medium, high, critical]}
      excludedServiceTiers: {type: array, items: {enum: [tier0, tier1]}, maxItems: 2}
steps:
  - id: isolate-other-devices
    type: action
    actionId: endpoint.isolate
    blastRadius: "{{ config.furtherDevicesLimit }}"
    params: {deviceIds: "{{ inputs.otherDevices }}", isolationType: "{{ config.isolationType }}"}
```

- The subset: `type` (`object` at the root; `string`, `integer`, `boolean`, `array`), `enum`,
  `minimum`, `maximum`, `maxItems`, `items`, `required`, `additionalProperties: false`,
  `format: entity-id`. No `$ref`, no `pattern`, nothing that runs.
- Three names have a meaning in code (`engine.py`):
  - `<name>Limit` as a step's `blastRadius`: the limit is the smallest of the catalog's, the
    action kind's ceiling and the configured value; above it at least one approval (a
    configured gate when the action needs none). A declared `maximum` above the kind's
    ceiling is refused when the playbook is loaded (`playbook_bounds_above_ceiling`);
  - `approvalFromRisk`: a human gate before every action step at or above that risk, the
    action `playbook.approval_gate` with the key `pb:<runId>:<stepId>:gate`, on top of the
    `approvals.yaml` steps (never the starter, as every gate);
  - `excludedServiceTiers`: a step whose targets include a host of those tiers
    (`vibesoar_worker.inventory.store.host_services`) is an error in the preview, so the run
    is refused; at run time the step fails before anything is requested.
- **What blocks a run** (`PlaybookConfigError`, `reason` a `PlaybookRefusalReason`, the
  schema path named, never the value; `preview` refuses the same way, before the ticket
  is read): `playbook_config_missing`, `playbook_config_invalid`,
  `playbook_config_outside_bounds`, `playbook_config_version_mismatch`,
  `response_config_unavailable` (the snapshot names the domain unavailable, fail closed),
  `playbook_bounds_above_ceiling`. An automation rule records
  `playbook_refused: <reason>`.
- **Which version is in force** (`configuration.response_in_force`): inside a job the
  version the process loaded (its number and compiled hash); before the domain's first
  activation, or outside the configuration runtime, the shipped baseline (version 1,
  `responseVersion` null). `PlaybookEngine(..., response=...)` takes another source
  (tests).
- The preview shows the configuration in force (`configuration`: `responseVersion`,
  `responseSha256`, `configSha256`, `values`); `playbook.started` carries `responseVersion`
  and `configSha256`; a run keeps the configuration it started with
  (`PlaybookRunRef.configuration`). A run started before FT-031 takes the configuration in
  force at its next `advance`, which version 1 makes today's literals.
- `suite.py` runs the previews of the `response` suite (`config/response/tests/*.yaml`) on
  synthetic tickets, and compares them under PROD and a candidate: the evidence that waives
  the domain's shadow evaluation.

**Version 1 changes nothing.** The shipped playbooks keep version 1; their literals moved
into the baseline values (`isolationType: Full`, `iocExpirationDays: 90`,
`purgeType: softDelete`, the catalog's limits, `approvalFromRisk: critical` while no shipped
step is critical, no excluded tiers). `tests/playbooks/test_configuration.py` proves the
canonical JSON of every shipped playbook's preview equal with the literal file
(`tests/playbooks/literal/`) and with the configured one, and `tests/playbooks/conftest.py`
binds version 1 (with empty values for the test playbooks, which declare no configuration)
for every test of the folder.

## Steps as actions

The built-in connector `vibesoar-orchestration` (registered with the action runtime when the
package is imported) offers:

| Action | Risk | Use |
|---|---|---|
| `playbook.approval_gate` | high (1 approval) | `type: approval, approvals: 1` |
| `playbook.dual_approval_gate` | critical (2 approvals) | `type: approval, approvals: 2` |
| `playbook.child_task` | low | `type: child_task`: inserts the child ticket (parent link, parent's classification, initial workflow state, `created_by` = starter) and its `ticket.created` event in one transaction; once per idempotency key |

The starter of a playbook is the requester of every run, so the starter can never approve a
step of their own playbook, and one person never fills two steps of a two-approver gate.

## Dry run (NFR-16)

`preview(...)` lists every step in order with action, connector, risk class, rendered params,
targets, blast-radius limit, whether the limit is exceeded and the approvals needed, plus all
distinct targets and the total approvals. It writes nothing and calls no connector.
`willRun` is false for steps a condition already rules out and null for steps behind a
condition on a step status. `start` runs the same preview first and refuses with
`PlaybookNotReadyError` if a step that may run has an error (unknown action, invalid params).

## Runs

- No playbook table: `PlaybookRunRef` (run id, playbook id and version, ticket, starter,
  inputs) is all a run needs. The run id is derived from ticket, playbook and the start's
  idempotency key, each step's action run uses the key `pb:<runId>:<stepId>`, and the step
  states are read back from the action runs. `advance` walks the steps and stops at the first
  step that is queued, running, waiting for approval, failed or rejected.
- Task `vibesoar.playbooks.advance` (queue `playbooks`, payload `{"ref": PlaybookRunRef}`,
  validated) advances a run and defers itself again: after 2 s while a step is queued or
  running, after 30 s while it waits for approval, not at all once finished. Queueing lock
  `playbook-run:<id>`. The worker's engine passes `defer_advance` as `schedule`, so `start`
  queues unfinished runs.
- Statuses: `running`, `waiting_for_approval`, `succeeded`, `failed`, `rejected`. A rejected
  approval ends the run; later steps stay `pending`, untaken branches are `skipped`.

## Events

Besides the `action_run.*` events of each step, each playbook fact is written once
(deterministic event id, aggregate `playbook_run`), with the activity consumer's keys
(`ticketId`, `verb`, `object`, `via: orchestration`) plus `playbookId`, `playbookVersion`,
`playbookRunId`:

| Event | Note on the ticket | Extra keys |
|---|---|---|
| `playbook.started` | R. Keller started playbook Credential stealer response via Orchestration | `mode`, `steps`, `targets`, `approvalsNeeded`, `responseVersion`, `configSha256` |
| `playbook.condition_evaluated` | KNOTS evaluated Further devices affected as false | `stepId`, `branch` |
| `playbook.waiting_for_approval` | KNOTS paused playbook ... at Isolate the device: approval needed | `stepId`, `actionRunId` |
| `playbook.completed` | KNOTS completed playbook ... | |
| `playbook.failed`, `playbook.rejected` | KNOTS stopped playbook ...: Isolate the device failed | `stepId` |
| `playbook.overlay_status` | KNOTS tracked playbook ... in external-soar: running | `externalRunId`, `overlayStatus` |

Input values and ticket text never enter these payloads (step titles are the playbook's own).

## Overlay mode (stub)

`mode: overlay` with `overlay: {connectorId, externalPlaybookId}` and no steps: the run
starts the playbook in an external SOAR with the action `soar.start_playbook` of that
connector (through the action engine, result `data.externalRunId`) and tracks it with the
read-only query `playbook_run` (`{"externalRunId"}` → one item with `status`: `started`,
`running`, `completed`, `failed`). An outage of the external SOAR keeps the run `running`.
`ExternalSoarStub` is an in-memory stand-in until a real SOAR connector exists; it is not
registered in the worker by default.

## Tests

`apps/worker/tests/playbooks/` (throwaway database as in `packages/db/tests/conftest.py`,
seeded with a slice of the demo world): the credential stealer playbook on `SEC-INC-48213`
end to end through the mocks, the activity consumer and the audit writer (ordered feed, one
entry and one audit record per event); blast radius stops and asks for approval; preview;
gates and four-eyes; rejection, failures, branches; idempotent starts; overlay; YAML safety;
the queue task.
