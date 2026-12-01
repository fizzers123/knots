# Notebook tests, replays and scenarios in the worker (NB-016)

The checks of a notebook version of ADR 0021 by kind (`docs/history/notebooks/NOTEBOOKS_BACKLOG.md` section 5),
reusing the flow and connector machinery by import, and the jobs that fill the run rows
the API's life cycle (NB-015) creates. Nothing here runs at PROD runtime.

| Kind | `unit_test` | Requests checks | TEST pipeline | Scenarios |
| --- | --- | --- | --- | --- |
| `bronze_intake` | sandbox, 100 % | `replay`, `read_purity`, `error_mapping` | the notebook's `events` and `inventory` ticks on a TEST tenant's pages | connector scenarios |
| `bronze_requests` | sandbox, 100 % | `replay`, `read_purity`, `error_mapping` | each query kind on a TEST tenant's pages; answers validated (CG8, ND8) | connector scenarios |
| `act` | sandbox, 100 % | `replay`, `read_purity`, `target_confinement`, `idempotency`, `error_mapping` | the generated checks in a TEST tenant | connector scenarios |
| `silver`, `decide`, `enrich` | sandbox, 100 % | — | `flows/pipeline.py` on synthetic batches (`flow_runs`, `TEST`) | flow scenarios |
| `gold` | sandbox, 100 % | — | its inputs' Silver record notebooks on a fresh TEST tenant's reads, then the Gold notebook on that Silver in a fresh kernel (`gold_pipeline.py`, NB-040; `flow_runs`, `TEST`) | Gold scenarios: `goldInputs` (Silver records), `expect.goldRecords`, one tick of a fresh kernel (`gold.py`, NB-042) |

## Modules

- `folder.py`: a capability folder from the working tree or from the content repository at a
  commit, read and compiled with NB-011's rules (`read_capability`, `CapabilityFolder.compile`
  with the sources' action namespaces); `NotebookUnderTest` is one notebook with its test,
  its source's fixtures and its scenarios in the layouts the reused code expects. The jobs
  check the notebook's (and test's) SHA-256 against the version; a mismatch is
  `hash_mismatch`, never a run.
- `sandbox.py`: a test in the flow sandbox (`knots.sandbox test`, Landlock, seccomp, limits,
  no network, an empty environment) in the flat copy every test is written for (FT-012,
  `layout.flat_test_copy`: `nb/<stem>.ipynb`, `nb/tests/test_<stem>.py`,
  `nb/fixtures/<source>/`, while the repository keeps the notebook in its kind's folder), with
  bounded result files read back. `folder.read_commit` reads the commit of a registered
  version as it is (`history=True`: before FT-012's move its notebooks are at the flat path).
- `unit.py`: `unit_test`, the notebook linted with its file name first (`kind_mismatch`,
  `request_name_not_literal`, `request_undeclared`, ...), then its test with line coverage of
  every code cell and `# pragma: no cover` not honoured (`knots.harness`). Failed ids:
  `unit_test:<test>`, `unit_test:coverage`, `unit_test:not_run`.
- `requests.py`: the compiled definition (manifest plus declared requests) through
  `connectors.replay.replay_definition` and `connectors.scenarios.planned_jobs`/`run_check`;
  the TEST pipeline records what a fresh TEST tenant of the in-process mock world answers
  (fixtures first), runs the notebook in the sandbox on exactly those pages through a
  generated test of fixed code (`BronzeReplay`, `RequestsReplay`), and validates in the
  worker: `record_invalid` (the query kind's result model), `too_many_items`,
  `answer_ref_unknown`, `cursor_ahead`, or the notebook's refusal code.
  An intake tick of the TEST pipeline, a generated check and a scenario's `fetch` read
  from `connectors.scenarios.fixture_since`: 30 days before the fixture world's reference
  time (`FIXTURE_WORLD_AT`, the replay world's fixed clock), never from the wall clock, so
  the seeded data of 2026-10-27 stays in the window whatever the date (AN-094). Production
  intake reads from its own cursor on the wall clock.
- `flowkinds.py`: a notebook of a flow kind as a flow version (`NotebookFlowRepository`,
  `MemorySource`), so `FlowRunner`, `pipeline.run_test_version` and `scenarios.run_scenario`
  run it unchanged with both hashes checked.
- `checks.py` and `cli.py`: `make notebooks-test` (`python -m vibesoar_worker.notebooks test
  --root capabilities [<capability>/<stem> ...]`), in `make check` and CI `notebooks:test`.
  An empty or missing `capabilities/` prints `0 notebooks` and passes. The flow scenarios'
  scratch database server comes from `flows.scenarios.check_server()` (AN-133):
  `VIBESOAR_TEST_DATABASE_URL`, else `VIBESOAR_SCENARIOS_SERVER_URL`, else a local
  `VIBESOAR_DATABASE_URL` (a fresh clone's `.env`; loopback hosts and the `local` profile
  only, one `scenario server: VIBESOAR_DATABASE_URL ...` line without its value). A refused
  server is printed once as `scenario server: <reason>`; the notebooks that need no server
  still run (flows README, "CI and local").
- `jobs.py`: the Procrastinate tasks on queue `notebooks`.
- `gold.py` (NB-042, every Gold notebook of wave J4): a Gold notebook's scenarios. The
  YAML names Silver records as `goldInputs` (`dataset`, `source`, `payloadRef`: the
  record as the Silver store holds it) and expects Gold records:

  ```yaml
  name: Rule 88 keeps the request that created it
  goldInputs:
    - { dataset: silver.inventory, source: fortigate, payloadRef: payloads/rule-88.json }
  expect:
    goldRecords:
      - id: the-rule
        dataset: gold.firewall_policy.firewall_rules
        fields: { ruleId: "firewall_rule:fw-zh-01-88", requestTicketId: FW-REQ-31402 }
  ```

  Each input is validated against its Silver dataset; the notebook runs as one `schedule`
  tick of a fresh sandboxed kernel whose reads see only those records (an undeclared input
  is `input_undeclared`, `knots.gold_records` finds nothing); what it emits is prepared by
  the capability's Gold `RecordWriter` (a refused record is an `error`) and the last record
  per key is checked, `count` exactly. No database, no mock world.
- `gold_pipeline.py` (NB-040, every Gold notebook of wave J4): a Gold notebook's TEST
  pipeline (`test_run`). For each Silver input it declares (an input without a source
  stands for every source its capability may read it from), the source's record notebook
  (`silver-<source>` in its home capability's folder, at the version's commit, or in the
  working tree for `make notebooks-test`) runs its own TEST pipeline on a fresh TEST tenant
  (`silver_records.pipeline`); the last record per key of those runs is the Gold notebook's
  input for one `schedule` tick of a fresh sandboxed kernel (`gold.run_gold_tick`), its
  emits prepared by the capability's Gold `RecordWriter`. It passes when every input's Silver
  passed, at least one input source has a record notebook (`NoSilverInput` otherwise), the
  tick ran through and no record was refused. The job (`run_test_pipeline` of a Gold version
  in TEST) writes one `flow_runs` row (TEST: Silver records in, Gold records out, refused
  count), the promotion gate's `test_run` evidence.

## The jobs (for NB-015)

Every job reads `capabilities/<capability>/` at the version's commit from
`VIBESOAR_FLOWS_REPOSITORY` and writes **only its run rows**: no version changes status, no
audit record, no activity entry, no signal, entity, Bronze, Silver or Gold row (a test counts
every table). The API moves the version and audits when it reads the results.

| Task | Arguments | Fills |
| --- | --- | --- |
| `vibesoar.notebooks.run_tests` | `notebookId`, `runIds` | `running` rows of `connector_test_runs` (Bronze, requests, Act): `unit_test` + `replay` + TEST pipeline, failed ids prefixed by check, `scriptCoveragePercent` = the notebook's coverage |
| `vibesoar.notebooks.run_scenarios` | `notebookId`, `runIds` | `running` rows of `connector_scenario_runs` (request kinds; one confined child and TEST tenant each) or of `scenario_runs` (flow kinds; one confined child and scratch database each) |
| `vibesoar.notebooks.test_version` | `notebookId`, `version` | the test report columns of a `draft` `flow_versions` row whose `flows` row has the notebook's `capability_id` and `notebook_stem` |
| `vibesoar.notebooks.run_test_pipeline` | `notebookId`, `version` | one `flow_runs` row (`TEST`) for a flow-kind version `in_test` |

A request-kind version is the `connector_versions` row of its source whose `content_sha256`
is the notebook file's SHA-256 and whose `commit_sha` is the commit (ND13, as
`vibesoar_policy.notebooks` checks); the run's `compiled_sha256` must equal the notebook's
compile at that commit. A scenario run's `check`, `scenario_id`, `scenario_sha256`,
`request_names` and `action_ids` are taken as for CN-022 (`planned_jobs` of the notebook).
Anything that does not match is an `error` run with `error:<code>` (test runs) or an
`error_summary` (scenario runs).

## Known limits

- An Act notebook in script form (several requests) travels in its check jobs under its
  compiled script path (`NotebookUnderTest.act_script_files`, NB-050) and the action sandbox
  runs it as that notebook; the job model bounds it at 88 KiB base64 (`CheckJob.scripts`),
  about 64 KiB of notebook. A script-form candidate in TEST gets its plan run on the
  notebook file at its commit (`connectors.scripts.SandboxNotebookPlanner`, NB-050c); a
  candidate the worker cannot run counts every PROD run as a render error, and the gate
  refuses it (fail closed).
  An Act scenario's query steps run on the source's requests
  notebook of the same folder (`CheckJob.sibling_definition`); a step that needs another
  action first (a release after a quarantine) has no home in one Act notebook's scenario.
- New Silver notebooks that `knots.emit` need the kernel runtime of NB-031 for their TEST
  pipeline. A Gold notebook's TEST pipeline reads only its inputs' record notebooks: an
  input of a moved normalise flow's source (its signals are not `silver_records`) adds
  nothing and is named in the summary.
