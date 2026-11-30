# Automations API (`vibesoar_api.automations`, KN-014)

Automation rules: "when this happens, run that VS-022 response playbook". The rules are data (`automation_rules`); the worker writes the built-in ones switched off and evaluates the enabled ones ([`vibesoar_worker.flows.automations`](../../../../worker/src/vibesoar_worker/flows/README.md#automations-automationspy)). There is no route to create or edit a rule.

| Route | Who | What |
|---|---|---|
| `GET /automations`, `GET /automations/{automationId}` | `soc_lead`, `platform_admin`, `auditor` | rules with trigger, conditions, playbook, risk and who asked and who switched it on |
| `POST /automations/{automationId}/enable` | `soc_lead` | switch on; a rule that requires approval (its playbook runs actions of risk medium or higher) is first only requested, and another person switches it on |
| `POST /automations/{automationId}/disable` | `soc_lead` | switch off, or withdraw a pending request; switching on again needs two people again |
| `GET /automations/{automationId}/runs` | readers | firings and their outcome, newest first |
| `GET /automations/{automationId}/scenarios` | readers | the rule's scenario tests at the content repository's head (LV-012): `capabilities/orchestration/automations/<rule>/scenarios/*.yaml` (NB-030; what the demo reset commits since NB-060), and only where the commit has no such folder for the rule the legacy `flows/automations/<rule>/scenarios/` (NB-060b). A scenario's `path` keeps the legacy form `flows/automations/<rule>/scenarios/<id>.yaml` (the contract's `ScenarioPath`); its hash is the file's that was read |
| `POST /automations/{automationId}/scenario-runs` (202) | `soc_lead` (`automation.test_run`) | names the head commit again; one `running` row per scenario, the worker queued; 409 `stale_commit`, `scenario_runs_running`, `no_scenarios`, `scenario_invalid` |
| `GET /automations/{automationId}/scenario-runs` | readers | newest first: expectation ids, reasons and field names only |

- **Four-eyes:** the policy (`automation.enable`) answers the first call with `enable_requested`, refuses the same person a second time (403 `second_person_required`) and lets another `soc_lead` switch it on; the database checks `enabled_by <> enable_requested_by` again. Already on: 409 `already_enabled`; already off: 409 `already_disabled`.
- **Runs:** `automation_runs` is under forced row level security, and a run on a work item is listed only if the caller may read that work item (`ticket.read`), so a platform admin sees the runs without a work item and never which work items a rule fired on. A page can therefore hold fewer than `limit` runs.
- **Fail closed** (NB-060b): the folder is chosen by whether `capabilities/` has one for the rule, never by whether its files parse. A broken file there is 409 `scenario_invalid` and an empty one `no_scenarios`, never the legacy folder's scenarios; the worker's child process finds them the same way at the run's commit, and a scenario it cannot read is `error` (`ScenarioInvalid`), never `passed`. No gate depends on a rule's scenarios: enabling a rule (the second SOC lead's four-eyes) and the canaries (`vibesoar_worker.canary`, their own definitions) never read them.
- **Scenario runs** of a rule run in the worker like a flow's (`vibesoar_worker.flows.scenarios`): an isolated copy of the mock world, a scratch database, the sources' built-in normalisers, the rule (and any other rule the scenario names) switched on, and every playbook only previewed (a dry run). Starting them writes `flow.scenario_runs_started` (aggregate `automation_rule`).
- **Audit:** `automation_rule.enable_requested`, `automation_rule.enabled`, `automation_rule.disabled` with the reason; no work item, so one audit record each and no activity entry. The playbook a rule starts writes its own `playbook.*` events on the work item.

Tests: `apps/api/tests/automations/`.
