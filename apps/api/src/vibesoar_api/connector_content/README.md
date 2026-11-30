# The connector life cycle (`vibesoar_api.connector_content`)

ADR 0018 sections 5 and 8, issue CN-020. Connector definitions (`connectors/<id>/`, K8) become **versions**, and every version goes through the life cycle of flows and configuration: sync and validation, TEST with a justification, the generated checks and author scenarios, the read and plan shadow, owner approval of action changes, four-eyes promotion, degraded and a bounded rollback, the emergency stop, evidence. **Nothing here changes what a connector sends**: the API registers versions and drives the life cycle; the loaders of every process switch to a promoted version in CN-021 (they poll `connector_activations`).

**Since NB-060** the products are read and acted on through the notebooks of `capabilities/` (`vibesoar_api.notebooks`), and the demo reset commits `capabilities/` only. The connector definitions stay until NB-090 as the shipped baseline in `connectors/`: KNOTS activates it as version 1 at the first start, it gives `health` and `describe` under `notebooks` (ND7), and it is what the rollback `VIBESOAR_CONNECTOR_SOURCE=content` reads (runbook section 18). A source stop on the capability page writes this module's stop row.

## Routes

Tag `connectors`, paths from the contract. Who may call what is the `connector.*` rows of the active policy (`vibesoar_policy.connectors.CONNECTOR_ROUTE_ACTIONS`), asked through `vibesoar_policy.engine.can`. Deny by default.

| Route | Who | Audit (one outbox event, no activity entry) | Justification in the record |
| --- | --- | --- | --- |
| `GET /connectors/definitions` | readers | — | — |
| `POST /connectors/definitions/sync` | `platform_admin` | `connector.versions_synced` | — (before deploy) |
| `GET /connectors/{id}/versions`, `.../versions/{v}` | readers (and the owner review, below) | — | — |
| `GET .../versions/{v}/diff?against=prod\|{v}` | readers, owner review | — | — |
| `POST .../versions/{v}/test-runs` (202) | `platform_admin` | `connector.tests_run` | once deployed |
| `GET .../versions/{v}/test-runs`, `scenario-runs`, `shadow-runs` | readers, owner review | — | — |
| `POST .../versions/{v}/deploy-test` | `platform_admin` (the author too) | `connector.deployed_to_test` | yes |
| `POST .../versions/{v}/scenario-runs` (202) | `platform_admin` | `connector.scenarios_run` | yes |
| `POST .../versions/{v}/approve-owner` | `approver` of the owner team | `connector.owner_approved` | yes |
| `GET .../versions/{v}/promotion-gate` | readers | — | — |
| `POST .../versions/{v}/promote-prod` | another `platform_admin` | `connector.promoted_to_prod` (with the gate as passed) | yes |
| `POST .../versions/{v}/mark-degraded` | `platform_admin`, `soc_lead` | `connector.degraded` | yes |
| `POST /connectors/{id}/rollback` | `platform_admin` | `connector.rolled_back` | yes |
| `POST /connectors/{id}/emergency-stop`, `/resume` | `platform_admin`, `soc_lead`; resume by another person | `connector.emergency_stopped`, `connector.resumed` | PROD's |
| `GET /connectors/{id}/actions/{actionId}` | readers | — | — |
| `GET .../versions/{v}/evidence` | `auditor`, `platform_admin` | `connector.evidence_read` | — |
| `GET /connectors/{id}/as-of?at=` | `auditor`, `platform_admin` | — | — |

Readers are `platform_admin`, `soc_lead` and `auditor`. The instance host is shown to platform admins only. Refusals: 403 `forbidden` with `details.reason` for the policy (`no_rule`) and for four-eyes reasons (`own_commit`, `own_contribution`, `own_deployment`, `promoter_not_admin`, `owner_not_in_team`, `owner_conflict`, `same_person`); 409 `conflict` with `details.reason` for everything else, and `details.gate` for a refused promotion. Mutations are rate limited per person (`VIBESOAR_CONNECTOR_CONTENT_*_PER_MINUTE`).

**The owner review's read path.** ADR 0018 section 8 gives `approver` no `connector.read`. An `approver` who holds `connector.approve_owner` and is a member of the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`, demo `ciso-office`) reads exactly the version under approval (in TEST, `ownerApprovalRequired`): its detail, its diff and its test, scenario and shadow runs. Any other version answers 404; lists, the gate and the evidence answer 403. The policy tables are unchanged (`rules.py`).

## Sync and validation

`sync` reads every folder under `connectors/` at the branch head through `ContentRepository.list_paths` and `read_path` (CF-020's `knots.repository`), and every commit that touches a folder (`path_commits`), oldest first. For each new commit by a mapped author (`VIBESOAR_FLOWS_AUTHOR_DOMAINS`, a known user):

- the files are hashed at the commit (`files.py`: one line `<content path> NUL <sha256> LF` per file, as CN-011's `folder_sha256`);
- **in the API** (pure code over the definition, K4): CN-011's folder rules and safe loader (`schema`), a scenario of the PROD version the commit removes (`scenario_removed`, ADR 0015), the compiler with its compile-time guardrails (`compile`), and `verify_compiled` on exactly the compiled hash (`kinds`, `guardrails`). The version is `validated`, or `invalid` with schema paths, reason codes and guardrail ids (`connector_checks`);
- **queued to the worker**: the replay tests and the script tests (CN-022, CN-023): one `running` row in `connector_test_runs` per validated version and one Procrastinate job `vibesoar.connectors.run_tests` (queue `connectors`, args `{"run_ids": [...]}`), inserted in the same transaction. The worker fills the run and writes the `replay` check; a failure can still make the version `invalid` (the state machine allows `validated` and `in_test` to `invalid`). The gate asks for a passing run and the replay check on exactly this compiled hash.

Commits by unmapped authors are skipped (counted in the event), and a later version that contains one is `invalid` (`unmapped_author`), so four-eyes can always name everyone who wrote a version. Commits by `knots@…` are a release's proposed version (`origin: upgrade`, listed as `upgradeProposed` in `connector.versions_synced`, as CF-020 lists `config.upgrade_proposed`). Folders of the code connectors (`cyberark`, `entra-pim`, `portal`, K3) never become versions (`codeConnectorsRefused`). A commit whose files equal a shipped baseline version (the demo reset committed `connectors/` unchanged until NB-060) is that baseline, not a new version, and nobody counts as a contributor up to it.

`reads_changed`, `actions_changed` and `owner_approval_required` are CN-011's structural diff against the version PROD runs at sync, written once. The gate recomputes the diff against today's PROD and takes the stricter of both (`facts.diff_summary`).

## Deploy, owner approval, promote

- **Deploy to TEST** (K15): a `validated` version, the commit and content hash named again, the files hashed again, a justification (plain text, 20 to 2000 characters, else 422; BD-001: no work item is read), a product the mock world models (else `not_promotable`, K13). A version already in TEST goes back to `validated`. It starts a **read shadow** when a read changed and a **plan shadow** when a declarative action changed (running `connector_shadow_runs` rows against PROD; CN-021's loaders add the counts), and the **generated checks and author scenarios** in a TEST tenant (running `connector_scenario_runs`: `read_purity` for every non-`GET` read and the requests of every native dry run, `error_mapping`, with actions `target_confinement` and `idempotency`, one `author_scenario` per `scenarios/*.yaml`; job `vibesoar.connectors.run_scenarios`).
- **Owner approval** (K5): `vibesoar_policy.connectors.owner_approval_allowed`, an `approver` of the owner team who is not the author, a contributor or the deployer, for a version in TEST that needs it, with the content hash, the compiled hash and the script hashes confirmed (CN-T15). The approval row (`approvals`, subject `connector_version`, the version row id) binds to that row, whose hashes are written once.
- **Promote**: `connector_promotion_allowed` with every fact read from the tables, the files and the PROD playbooks (`facts.gate_inputs`), the files hashed again first. The dependency check (CG20, K14, `dependencies.py`): removing an action a PROD playbook uses is `action_in_use` (the playbooks the installed worker ships, `vibesoar_worker/playbooks/library`, located without importing the worker; `VIBESOAR_CONNECTOR_CONTENT_PLAYBOOK_DIR` overrides; unreadable playbooks refuse the promotion with `playbooks_unavailable`); raising an action's effective risk above the `maxRiskClass` of a switched-on automation rule whose playbook runs it is `automation_risk_raised`. On success the previous PROD version is retired, running shadows end, and one `connector_activations` row (`promote`) is the switch. The event holds the gate as it was passed.

## Degraded, rollback, emergency stop

- **Mark degraded**: the PROD version, with a reason (`vibesoar_policy.connectors.mark_degraded_allowed`).
- **Rollback** (`connector_rollback_allowed`, CN-T5): any platform admin, from a degraded PROD version to exactly the version its promotion replaced, only if that version still passes today's kinds and guardrails (`verify_compiled`) and its replay run passed on its compiled hash (the shipped baseline is proven by the golden wire log), never past `restorePrevious: blocked`. A version in TEST gets new shadows against the restored PROD.
- **Emergency stop** (K18): a `stop` row in `connector_activations` (the version stays), the banner (`ConnectorDefinitionSummary.stopped`), one audit record with PROD's justification. **Resume** names the stop again and is refused for the person who stopped it (`same_person`); the database trigger repeats the rule.

## Baseline, break-glass and `vs-connectors`

- **Baseline** (`activation.ensure_baseline`, ADR 0018 section 9, step 5): on the first start without an activation, every shipped definition (`VIBESOAR_CONNECTOR_BASELINE_DIR`, default `connectors/` of the repository) that compiles becomes version 1 in PROD, activated by `knots` (`connector.baseline_activated`). Idempotent, under an advisory lock. Off by default; a stack sets `VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START=true`. The image must ship `connectors/` for it (CN-024).
- **`vs-connectors check [--repository <path> | --no-repository]`**: every PROD definition against this release's code: the stored value hashes the same and passes today's kinds and guardrails; its files at the commit (or the shipped baseline) recompile to the same hash. Exit 1 blocks the upgrade.
- **`vs-connectors activate --connector <id> --version <n> --reason <text>`** and **`vs-connectors stop --connector <id> --reason <text>`**: break-glass on the host with the database owner role. Both write `connector.break_glass`, chain it at once and sign an audit checkpoint (ADR 0006); without the checkpoint key nothing changes. `activate` re-activates a version that was in PROD before (the banner flag is the last switch being `break_glass`, until the next promotion or rollback); `stop` is resumed by a person through the API.

Every report line is JSON with ids, versions, hashes and reason codes. Exit codes: 0 success, 1 a check failed or the step was refused, 2 usage, configuration or connection error.

## What never leaves

Answers, events and refusals carry ids, counts, hashes, request names, schema paths, test and expectation ids, reason codes and field names. A version's documents are its committed files (slot names, never a secret or a reference value); no answer holds an instance URL, a rendered path or a product response (`tests/connector_content/test_answers.py` sweeps every read route for every role).

## Modules

| Module | What |
| --- | --- |
| `routes.py` | the 21 routes, rate limits, the start hook |
| `reading.py` | the read routes, the action page, evidence and as-of |
| `lifecycle.py` | sync, test runs, deploy, scenarios, owner approval, gate, promote, degraded, rollback, stop, resume |
| `validation.py` | the static checks of a version, the change flags, today's check |
| `facts.py` | the facts of the promotion gate, the planned checks |
| `dependencies.py` | CG20 against the PROD playbooks and the switched-on automation rules |
| `files.py`, `common.py`, `store.py`, `views.py`, `rules.py` | files at a commit, the one event per step, queries, contract views, authorization |
| `activation.py`, `cli.py` | the baseline, break-glass, `vs-connectors` |

## The content lint (AN-071)

`_sync_connector` lints every action script `actions/<name>.py` of every new version (`connector_content/lint.py`) and stores the findings per script hash (`content_lint`). The gate's `lint` check (after `owner_approval`, before `four_eyes`) refuses `lint_blocking` while a blocking finding of a script has no approved, unexpired waiver, and `lint_unavailable` when the files at the commit cannot be read. Warnings never block. The waiver routes are `requestConnectorLintWaiver` and `decideConnectorLintWaiver` ([`content_lint`](../content_lint/README.md)). They are refused for a notebook's connector chain (`moved_to_notebooks`).
