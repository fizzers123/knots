# Notebook flows and automations (`vibesoar_worker.flows`, KN-014)

Flows are Jupyter notebooks for one step of the data flow (ingest, normalise, enrich, correlate, route) or for one decision of a KNOTS Simple capability (detect, score, assess, triage; see "Decision flows"), written by platform admins, versioned in git, deployed to TEST and promoted to PROD by another platform admin ([ADR 0011](../../../../../docs/adr/0011-jupyter-notebook-flows-for-the-data-flow.md)). This module runs them. The API side (sync, deploy, promote, enable, content, runs) is `vibesoar_api.flows`; the SDK a notebook uses is `packages/knots-sdk` (`import knots`); the shipped flows are the Silver, Decide and Enrich notebooks of [`capabilities/`](../../../../../capabilities/README.md) since NB-030 and NB-033 (each continues its flow's id and history); the legacy folder `flows/` keeps the flow tests and the move proofs until NB-090.

```
git commit ─► syncFlowVersions (API) ─► draft ─► test_version (worker, sandbox) ─► tested
           ─► deployFlowVersionToTest ─► in_test ─► TEST pipeline (synthetic batches)
           ─► promoteFlowVersionToProd (another admin, hashes confirmed) ─► in_prod
           ─► enableFlow ─► PROD: the signal intake / the enrichment run the promoted commit
```

## Where flows run

| Stage | In PROD | Fallback when no flow is enabled and promoted |
|---|---|---|
| `normalise` (or `ingest`) of a source | `FlowNormaliser` (`normaliser.py`), registered for every source at import through `signals.normalisers.register`: the intake calls it like any normaliser | the KN-013 Python normaliser of that source, unchanged |
| `enrich`, source `servicenow-cmdb` | `FlowServiceLinker` (`enrichment.py`), the `service_linker` that `enrichment.runtime` gives the pipeline: the flow emits the affected hosts, the worker links them with `inventory.store.link_ticket_services`; a failed run links nothing; after 3 failed runs in a row the circuit opens for 5 minutes (audited `flow.circuit_opened`, each call a failed run `CircuitOpen: built-in linking`) and the built-in linking runs | the built-in linking of every host |

- **Moved flows run from their capability folder** (NB-030, ADR 0021 ND13). A notebook version of a flow kind (a `flows` row with a capability and stem, a version with a manifest hash: Silver, Enrich and Decide notebooks) is read at its commit from `capabilities/<capability>/<stem>.ipynb` and `tests/test_<stem>.py` (`VersionRef.notebook_path`, `test_path`), both hashes checked as for any flow; the versions of the legacy flow folder (`flows/<id>/`, a moved flow's history too) are read there. Its PROD lookup cap is its `metadata.knots.maxClassification` (`Notebook.max_classification()`, `internal` without one). So the intake's `FlowNormaliser`, the enrichment's `FlowServiceLinker`, the decision runner, the shadow tap and the recorded shadow run a moved notebook unchanged.
- **PROD runs only the promoted version** of an enabled flow (`in_prod`, or `degraded` after a failing canary until it is rolled back, LV-013: `store.prod_versions` uses `IN_PROD_STATUSES`). It never falls back to code that was not promoted. Which version is active is cached for 10 s per process.
- **A failed run never loses its batch (LR-7).** When such a flow exists for a source and its run fails as a whole (sandbox unavailable, `fd_budget`, hash mismatch, timeout, the kernel died, an exception), `FlowNormaliser.normalise_or_hold` raises `signals.intake.BatchHeld`: the intake's poll stores nothing, does **not** save the cursor, and reads the same batch again after a backoff (`VIBESOAR_SIGNALS_HOLD_RETRY_SECONDS`, 5 s, doubling up to `..._MAX_BACKOFF_SECONDS`, 300 s, for environment failures). A batch that keeps failing on its content (the flow code ran and raised, `item_caused`) is halved after `..._ISOLATE_AFTER` (3) failures in a row until the one item the promoted flow cannot take is found; only that item is then rejected (`normaliser_error`) and counted in `vibesoar_signals_quarantined_total`. Timeouts and refused runs are never blamed on an item: they are retried until the cause is gone. **Alert** on `vibesoar_signals_source_held_seconds > 300` (a source stuck behind a failing flow; disable the flow or roll back, the built-in normaliser then takes the batch) and on `rate(vibesoar_signals_quarantined_total[1h]) > 0`; `vibesoar_signals_batch_retries_total` counts the held polls. Other callers of `normalise` (portal reports, the backfill) keep the old behaviour: a failed run rejects their items as `normaliser_error`. Residual: a quarantined item is not stored anywhere for a replay (that needs a dead-letter table, a migration); the product still has it, and the metric names the source.
- **One flow per source** (LR-3). Two enabled, promoted flows for one source (the API refuses that) run neither: the batch is held (`AmbiguousFlows`); two CMDB enrichment flows link nothing.
- **TEST** (`pipeline.py`) runs the version in TEST on synthetic batches only: one busy hour of the source's simulated items (`vibesoar_connectors_mock.sources`), synthetic portal reports, a synthetic work item for the CMDB flow. What it emits is validated and counted, then dropped.
- PROD source runs record which flow version produced each signal (`signal_flow_origins`, migration 0013); automations use it.
- Every run is a `flow_runs` row with environment, status, input, output and rejected counts and an error summary (exception type, cell, line, never a value). The executed notebook is never stored; kernel output goes to `/dev/null`.

## Decision flows (`decisions.py`, `decision_tasks.py`; SIMPLE, SM-001, [ADR 0016](../../../../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md))

**Where capabilities register.** Each capability puts its `DecisionSpec`s in `vibesoar_worker.<package>.decision_spec` and calls `register` there. `spec_for` and `registered` import every such module once (`discover_specs`), so the worker and the confined scenario child see the same catalog. Keep these modules and their package `__init__` light. A module that fails to import registers nothing: its points keep the empty catalog, so findings are rejected and the decision falls back (fail closed), logged as `decisions.spec_import_failed`.

A decision flow (stage `detect`, `score`, `assess` or `triage`) makes one `DecisionPoint` of a KNOTS Simple capability. The plumbing is here; the capabilities (SM-010 to SM-020) plug in like this:

```python
from vibesoar_worker.flows import decisions

decisions.register(
    decisions.DecisionSpec(
        point=DecisionPoint.FIREWALL_CHANGE_RISK,
        default=today_s_python_check,  # S4; ignored for fail_closed points
        finding_kinds=frozenset({"overlap", "shadowed", "unused"}),
        message_keys=frozenset({"firewall.finding.overlap", ...}),  # texts in the web catalog
        factor_names=frozenset(),  # scores only
        synthetic_inputs=(("ticket:FW-CHG-0000001", {...}),),  # the TEST pipeline
        synthetic_lookups=StaticInventory(rulebase={...}),
    )
)

# when the capability needs a decision (in its own transaction):
decision_id = await decisions.request(session, point, "ticket:FW-CHG-48250", context, now=now)
# after the commit: queue it (best effort; the minute sweep is the backstop)
await decisions.defer(point)
# to show it: pending, then decided / fallback / failed, with decidedBy or fallbackReason
found = await decisions.latest(session, point, "ticket:FW-CHG-48250")
```

| Piece | What it does |
|---|---|
| `request` | a `pending` row with the context (validated as `DecisionInput`, at most 64 KiB, the subject kind the point allows); a pending request for the same point and subject is reused |
| `vibesoar.decisions.<capability>` | queue `decisions`, one queueing lock per point: `DecisionRunner.decide_pending(point)`. `vibesoar.decisions.sweep` (every minute): every point with due requests |
| `DecisionRunner` | **claims** due requests with a lease (`attempts` + 1, `not_before` = now + `VIBESOAR_DECISIONS_LEASE_SECONDS`, committed before the run), runs the point's one enabled PROD version (`store.prod_versions`, `in_prod` or `degraded`) in the sandbox with PROD lookups at the flow's cap, recorded in `flow_runs` and offered to running shadow runs; resolves each item (contract strictly, `knots.decisions`; the point's subjects and verdicts; the spec's catalog) and stores it with one `decision.recorded` outbox event (ids, status, version, fallback reason, rejected field names) and `vibesoar_decisions_total{point,status,reason}` |
| held batches (LR-7) | a run that fails as a whole keeps its items `pending` with a backoff (`VIBESOAR_DECISIONS_RETRY_SECONDS`, 10 s, doubling) and retries each on its own; after `VIBESOAR_DECISIONS_MAX_ATTEMPTS` (3) an item falls back (`run_failed`) |
| the fallback (S4) | `no_flow`, `ambiguous_flows` (two enabled PROD flows: neither runs, LR-3), `run_failed`, `no_record`, `skipped`, `record_rejected`: the registered default for `knots_default` points; `unknown`/`high` for `fail_closed` points (and for assessments and verdicts without a default); `failed` for scores and detections without one. A default that raises or answers for another subject fails closed |
| TEST pipeline | `pipeline.synthetic_batch`: the spec's `synthetic_inputs` and `synthetic_lookups` |
| scenarios | `scenarios._decide`: the scenario's `decisionInputs` and `lookupsRef` through `decisions.evaluate` (TEST, nothing recorded), observed as `ObservedDecision` and checked by `knots.scenario.check` |
| shadow runs | `shadow.decision_view`: verdict, risk class, score bucket (10), finding kinds or scoring factors; detections by rule and severity |
| canaries | definitions with `decision` (`canary/definitions.py`): the request is bound to the canary run (`testing`); step `decision_recorded` |

The sample point `sample_score` registers its default (`sample_default`, the same rule as `ueba/decide-sample-score`, formerly the flow `simple-sample-score`), catalog and synthetic inputs in `decisions.py` itself. Tests: `apps/worker/tests/decision_flows/` (`test_life_cycle.py` is the SM-001 acceptance: sync, unit test, TEST, scenarios, promotion, canary, a customer change with a shadow run and its promotion).

## Isolation (what the demo uses)

`sandbox.py` (worker side) and `knots.sandbox` (the launcher, trusted code that runs in the kernel process before any flow code):

| Control | Mechanism |
|---|---|
| Separate process | `nbclient` starts the kernel as `python -I -m knots.sandbox run <config>` through `jupyter_client` (no Jupyter server), over Unix sockets (`ipc` transport), in a new session; killed with its process group after the run |
| No network | **seccomp** filter: sockets only `AF_UNIX` + `SOCK_STREAM`, `connect()` refused (the SDK channel is connected before the filter), no `io_uring`; plus **Landlock** TCP rules (ABI 4+, no bind or connect) and abstract Unix socket scoping (ABI 6+). ipykernel's two own TCP sockets (IOPub pipe for forked subprocesses, debugger) are switched off before the kernel starts |
| No secrets | an empty environment plus an allowlist (`environment()`: channel path, run token, locale, `HOME`/`TMPDIR` = the run's private 0700 directory); **Landlock** file system rules: read only the Python installation, the virtual environment, the SDK source and system libraries; read and write only the private directory. No `.env`, no secrets file, no repository, no home, no `/proc` (so no other process's environment) |
| Other processes | seccomp: `prlimit64` and `rt_*sigqueueinfo` only on the kernel itself; `sched_set*`, `setpriority`, `ioprio_set` on any other task are answered without effect (libzmq sets its own threads' scheduling and treats an error as fatal); the test runner may not `bind` or `listen` at all; run mode requires Landlock ABI 6+ (signals and abstract sockets scoped) |
| No actions | the SDK has no action call; the worker's packages (connectors, database) are not readable; seccomp refuses `fork`, `vfork`, `execve`, `clone` without `CLONE_THREAD` (no subprocess), `ptrace`, `process_vm_*`, signals to other processes, namespaces, mounts, BPF, keyrings, kernel modules |
| Limits | `RLIMIT_AS` (memory, `VIBESOAR_FLOWS_MEMORY_MB`, 1024), `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, no core dumps; nbclient timeout per cell (`VIBESOAR_FLOWS_CELL_TIMEOUT_SECONDS`, 30) and per run (`..._RUN_TIMEOUT_SECONDS`, 90), the test's own (`..._TEST_TIMEOUT_SECONDS`, 120) |
| Fail closed | the launcher checks the confinement (an IP socket and a `/proc` read must fail) and reports `ready` on the channel; anything else (no Landlock, not x86-64, a limit that cannot be set) ends the process before flow code runs and the run is `SandboxUnavailable: <step>` |

Network namespaces (`unshare -n`) are not used: they need user namespaces, which containers often do not have; seccomp works everywhere `no_new_privs` does. Requirements: Linux x86-64 with Landlock enabled (kernel 5.13+, `landlock` in `/sys/kernel/security/lsm`) and a container runtime that allows `landlock_*` and `seccomp(2)` (Docker 24+ default profile).

## Lookups (review H2)

`lookups.py`: a run may look up only the entities its batch names (every `<kind>:<key>` string in its items) and at most one hop further (entities a `neighbours` call on one of them returned); a service only after a `hosts` lookup returned it; nothing above the run's cap (`internal` in TEST, the notebook's `metadata.knots.maxClassification` in PROD, lowered by `FlowRunner.run(cap=...)`, never raised; a host counts at the higher of its own and its service's classification). A shadow candidate gets **no lookups** at all (LR-2). TEST runs of the CMDB flow get `pipeline.SYNTHETIC_INVENTORY` (`static_lookups`), never the database.

## Records and the channel

`channel.py`: one Unix socket per run in the private directory, one client. The first message must be the launcher's `sandbox` status, then `hello` with the run token (random, per run), then only `batch`, `emit`, `skip`, `lookup` (run) or `report` (test). Anything else closes the channel and fails the run. Every message but `emit` is limited to 64 KiB (`emit` to 128 KiB), each run has a budget of `batch`, `skip` and `lookup` calls (a call over budget fails the run), and more than 5,000 operations in one second stop it. The test runner's channel takes exactly one report. Kernel output is dropped as it arrives and kernel messages are capped at 1 MiB. `records.py` (`RunSink`) validates every emitted record against the contract (`SignalRecord`, `Entity`, `ContextSection`) before anything is kept; a broken record is answered `accepted: false`, rejected and counted. `skip` reasons must come from a fixed catalog (`schema`, `bad_time`, `empty_title`, `normaliser_error`; any other is `flow_rejected`) and field names must be keys of the item's own payload, so nothing a flow reports can carry values into the logs. Lookups (`lookups.py`) are read only: hosts and services of the synced inventory, entities and edges of the graph, bounded.

## Tests of a version

`FlowRunner.test` reads notebook and test **from the commit**, checks both SHA-256, and runs `python -I -m knots.sandbox test` in the same sandbox: pytest on `test_flow.py`, coverage of every code cell with the exclusion list cleared (`# pragma: no cover` counts), report over the channel, validated as `FlowTestReport`. A process that ends without a report, a notebook outside the allowed imports or a failing test leaves the version `draft`. The report is stored with the version (commit and both hashes) and audited (`flow.version_tested`).

## Notes and residual risks

- **Parameters** reach the kernel over the channel (`knots.parameters()`), not as a JSON literal written into a cell: the injected cell after the `parameters` cell is fixed code (`globals().update(...)` with the names the cell declares, checked against their default types). Nothing is ever pasted into code.
- **Test reports** are counted by pytest and coverage inside the sandboxed test process, next to the author's test code. A test written to tamper with them from the inside could fake a report. The promoter reviews the test as well as the notebook, the TEST pipeline runs the version on synthetic batches, and CI runs the same test independently on every merge to `main` (ADR 0011).
- **The repository is trusted**: the local mock believes the author addresses git records. The configured repository must be an admin-owned path (in compose, mounted read only); GitLab with verified pushers replaces it before production. `git` runs with `safe.directory` for that path only, `core.fsmonitor=false` and no hooks.
- **Kernel start** costs about a second per run, so flows work on batches (the intake's batch per source and poll).
- **File descriptors (fixed, `bf-flow-fd-leak`).** A worker running PROD flows on the live stream died after about nine hours: first `OSError: [Errno 24] Too many open files` in a heartbeat thread's `asyncio.new_event_loop()`, then `ZMQError` and `RepositoryUnavailable` (the git read could not open a pipe) for every run, finally libzmq aborted the process (`Too many open files (src/epoll.cpp:38)`). **Cause:** `execute_notebook` passes its own kernel manager to nbclient, and nbclient cleans up only a kernel manager it created (`owns_km`), so the kernel *client* of every run was never stopped: its own zmq context (I/O and reaper threads, two epoll and several eventfd descriptors), its shell, IOPub, stdin and control sockets and its heartbeat thread with an event loop of its own (an epoll and a socket pair) stayed open, about 13 descriptors and one thread per run (measured: 6 descriptors before the first run, 130 after ten). The libzmq abort came from creating a fresh context per run: libzmq cannot fail gracefully when it cannot create a context thread's epoll descriptor. **Fix** (`sandbox.py`): every run releases its kernel in `finally` (`_release`: kill the process group, stop the client's channels, close the manager's control socket and connection file), also on a timeout, a failure or a cancellation; all runs share one zmq context per process (`kernel_context`, never terminated, so no context threads are created per run); the client runs without heartbeat (liveness comes from the kernel manager polling the process); a fixed kernel spec avoids the kernel spec search, which created an IPython temp directory in the worker per run when `HOME` is not writable. After the fix the process stays at 11 descriptors over 30 runs. `SyncRuntime.close()` (used by `ScenarioRuntime`) now joins its thread and closes its loop. nbclient turns any cancellation of a running cell into `DeadKernelError`; a run that hits its own deadline is now reported as `RunTimeout` (it was `KernelDied`), and a caller's cancellation propagates after the kernel is released.
- **Descriptor budget (defence in depth).** Before every run and every test (`runner.py`, `sandbox.py`) the worker counts its open descriptors (`/proc/self/fd`); within `VIBESOAR_FLOWS_FD_RESERVE` (128) of the soft `RLIMIT_NOFILE` the run is refused before anything opens, as `SandboxUnavailable: fd_budget`: recorded, its batch held by the intake and read again once descriptors are back (LR-7; before, it was rejected as `normaliser_error`), the worker keeps running. A run that still runs out of descriptors (or memory or processes) on the way fails as `SandboxUnavailable: <errno>` (`EMFILE`), only that batch is held (read again later), and the next run starts normally once descriptors are back. Metrics (`metrics.py`): `vibesoar_worker_open_fds`, `vibesoar_worker_fd_soft_limit` and `vibesoar_flows_runs_refused_total{reason="fd_budget"}`; alert when open descriptors climb steadily. Tests: `tests/flow_runs/test_fd_leaks.py` runs flows many times through the intake, the enrichment, the shadow tap, the test runner and the scenario child, failing and timed-out runs included, and checks that the descriptor count stays flat (before the fix: 364 descriptors leaked over 30 intake runs). Residual risk: a library that leaks inside the kernel process is contained (the process is killed per run); a new leak in the worker shows as a rising gauge and, at worst, refused runs instead of a dead worker.

## Automations (`automations.py`)

Rules "when this happens, run that VS-022 response playbook". The worker writes the built-in rules (`phishing-purge-reported`, `isolate-critical-edr`) switched off, with `maxRiskClass` from the action catalog (an unknown action counts as critical; approval gates as high or critical), `requiresApproval` exactly for medium or higher (also a database CHECK), and explicit `input_bindings` (playbook input to entity kind). Every 10 s each enabled rule is evaluated once per event since it was switched on (at most one hour back): `ticket.created` and `ticket.transitioned` outbox events, and stored signals of the rule's kind.

- Before a rule fires, whoever switched it on must still be an active `soc_lead`; otherwise the rule switches itself off (`automation_rule.disabled`, audited) and does not fire (review M4).
- Conditions test the `AutomationConditionField`s only. Inputs come only through the rule's bindings; a single-entity input with more than one candidate is refused (`ambiguous_input`, review L1).
- A signal produced by a flow may start only a low-risk playbook listed in `VIBESOAR_AUTOMATIONS_FLOW_ORIGIN_PLAYBOOKS` (default none; `flow_origin_not_allowed`), and the run's message names the flow version (review M4).
- **Test data never acts** (LV-013, `vibesoar_policy.testing.automation_mode`): for a `testing` signal or an event on a work item tagged `testing`, the rule is evaluated as usual but the playbook is never started. At most the engine previews it (`PlaybookEngine.preview`, changes nothing), and the run is `skipped` with `dry_run: <outcome>` (`would_start`, `not_ready`, or the skip reason). The PROD canaries check this (`vibesoar_worker.canary`).
- The playbook starts through the engine with the person who switched the rule on as starter (so they cannot approve its gates), idempotency key `automation:<rule>:<event>`. Every evaluation is an `automation_runs` row: `started` with the playbook run, or `skipped` with `conditions_not_met`, `no_work_item`, `inputs_missing`, `ambiguous_input`, `flow_origin_not_allowed` or `playbook_refused: <error>`.

## Scenario tests (`scenarios.py`, LV-012, ADR 0015 level 2)

A scenario is an **effect test**: raw product events in, expected signals, work item, context sections and automation runs out. Format and checks live in `knots.scenario` (shared with the API):

```
capabilities/<capability>/scenarios/<stem>/<id>.yaml   a notebook's scenario (FlowScenario fields, camelCase)
capabilities/<capability>/scenarios/<stem>/payloads/<name>.json   one raw product event per file
capabilities/orchestration/automations/<rule>/scenarios/...   an automation rule's (read first, below)
flows/<flow>/scenarios/<id>.yaml                       the same in a legacy flow folder (until NB-090)
flows/automations/<rule>/scenarios/...                 an automation rule's, legacy (only without the folder above)
```

An automation rule's scenarios are read from `capabilities/orchestration/automations/<rule>/scenarios/` (NB-030, what the demo reset commits since NB-060), and only where the commit has no such folder for the rule from the legacy `flows/automations/<rule>/scenarios/` (NB-060b, `automation_source`, the same rule as the API's). A broken or empty folder in `capabilities/` is an error, never the legacy folder's scenarios; a scenario's `path` keeps the legacy form (the contract's `ScenarioPath`).

```yaml
name: Credential stealer on a managed laptop becomes an incident
inputs:
  - {product: defender-xdr, kind: alert, payloadRef: payloads/credential-stealer.json, offsetSeconds: 60}
expect:
  signals:
    - {id: xdr-alert, kind: alert, severity: high, entityRefs: [device:laptop-zh-0412, ip:203.0.113.47], titlePattern: "^Credential stealer"}
  workItem: {id: incident, type: incident, priority: high, assignmentGroupId: soc-l1}   # or {id: x, none: true}
  contextSections:
    - {id: endpoint-section, kind: endpoint}            # status ok and non-empty by default
  automationRuns:
    - {id: no-isolation, ruleId: isolate-critical-edr, outcome: skipped}
```

The loader refuses (without quoting content) a file over 64 KiB, YAML aliases, the fields KNOTS sets itself (`id` is the file name; `path`, `sha256`, `flowId`, `automationId`), payloads outside `payloads/<name>.json`, and an expected entity whose key is not in the scenario's own input (nothing from PROD can be named, ADR 0015 trust model). A failure is `expectationId`, a reason (`missing`, `unexpected`, `mismatch`) and for a mismatch the **field names** (`entityRefs`, `severity`, `priority`, `data`, ...), never values. A run that cannot check its expectations is `error` with a summary of class names (`FlowRunFailed: <the runner's summary>`, `UnknownProduct`, `HashMismatch: scenario`, `ScratchUnavailable: ...`, `Timeout`, `Lost`). Every shipped flow has two scenarios (a positive story and an edge case) and each built-in rule one.

**How a run works:**

1. **World.** `ScenarioWorld` (`create_tenant`, `inject`, `delete_tenant`, the tenant's `sources()` and products). `InProcessWorld` gives each run a fresh copy of the mock world: `build_sources(generate=False, scheduled_outages=False)` (only the injected events, published through `publish`) and `build_suite()` (the products enrichment asks, demo baseline). Time is fixed: inputs at `2026-10-28T09:00Z` plus `offsetSeconds`, the world read one minute after the last.
2. **Scratch database.** `scratch_database()` creates a database of its own on the scenario server, migrates it (about half a second) and drops it afterwards, also on errors. **The scenario server (LR-8):** `VIBESOAR_SCENARIOS_SERVER_URL` has **no default** (without it every run is `error`, `ScratchUnavailable: NoScenarioServer`); a server at the PROD database's host and port (`VIBESOAR_DATABASE_URL`, compared on the effective libpq host, `hostaddr` and port, `?host=` included, loopback names as one) is refused (`ScratchUnavailable: ProdServer`), except on a developer laptop with `VIBESOAR_SCENARIOS_LOCAL_SHARED_SERVER=true`, `VIBESOAR_ENVIRONMENT=local` and loopback hosts only. The login needs `CREATEDB`, and for a role per run `CREATEROLE` with `ADMIN` on `app_rw`, never superuser; its password comes from the secrets provider (`VIBESOAR_SCENARIOS_PASSWORD_REF` over `VIBESOAR_SCENARIOS_SECRETS_FILE`), not the URL. **A role per run** (`VIBESOAR_SCENARIOS_ROLE_PER_RUN`, on): the run's database (`REVOKE ALL ... FROM PUBLIC`) gets a login role of the same name, a member of `app_rw` only (the worker's own privileges) with `CONNECT` on that database alone and a random password; the child and the scenario's PROD code paths use it, so a child never holds the `CREATEDB` login and one run cannot open another's database. Database and role are dropped together. Names are `<prefix><epoch seconds>_<random>`; **the sweep** (in `vibesoar.flows.content_tests_expire`, every 5 min) drops this login's scratch databases and run roles older than `VIBESOAR_SCENARIOS_MAX_AGE_MINUTES` (60), which a worker killed during a run leaves behind (names without a time are from before LR-8 and always stale). **Why a scratch database and not in-memory stores:** the correlation (`SignalCorrelator`), the intake's store, the enrichment and the automation evaluation are SQL against the real schema (advisory locks, row level security, triggers, the ticket number sequence); in-memory stores would be copies of that code. With a database of its own the unchanged PROD code paths run, PROD's tables, locks and sequences are never touched (a test counts the PROD rows before and after, and the ticket numbers of PROD are not consumed), and nothing has to be cleaned up. A transaction on the PROD database that is rolled back was rejected: sequences are not transactional (it would consume live incident IDs, L5) and the detection lock would hold up the PROD intake.
3. **The version under test** is staged in the scratch database as its flow's PROD version (synthetic actors `scenario-author`, `-deployer`, `-promoter`; the real commit and hashes), so `FlowNormaliser` and `FlowServiceLinker` run exactly that commit in the sandbox, hashes checked, flow origins recorded. Other sources keep their built-in normalisers. Automation scenarios use the built-in normalisers and switch their rule on (signals of a flow scenario come from the flow, so `flow_origin_not_allowed` holds as in PROD).
4. **Run** the intake (`SignalIntake.poll_once` with the correlator), enrich every work item it opened (`EnrichmentService`, products of the tenant), evaluate the rules the scenario names with `DryRunStarter` (the playbook's refusals and preview only: no action, no approval, no event), **read back** (`observe`) and **check**. A failed run of the flow under test makes the scenario `error`.
5. **Store** (worker task only): the `scenario_runs` row's status, failures and summary. It is the only PROD write.

**Isolation from the PROD intake.** Registering normalisers is process-wide, so the worker's task `vibesoar.flows.run_scenarios` runs each scenario in a **child process** (`python -I -m vibesoar_worker.flows.scenarios child`): the job (with the scratch URL) on stdin, a private 0700 directory as working directory, output to `/dev/null`, a result file validated with Pydantic, killed after `VIBESOAR_SCENARIOS_TIMEOUT_SECONDS` (240). Its environment has no `VIBESOAR_*` variable except the sandbox's, the automations' and the signal intake's settings, so it never learns the PROD database URL. **Landlock on the child (LR-6 follow-up, `confine.py`):** before it reads its job's repository or opens a connection, the child restricts itself to the Python installation, the virtual environment and `sys.path` (read and execute), the system libraries and `/usr/bin` (`git`), a few files of `/etc` (name resolution, time zone, `git`), the job's **git directory only** (never the working tree, which in development is the whole repository with `secrets/`), the connectors' dev secrets file in `http` mode (its scenario token), and its private directory (read and write; also its `HOME` and `TMPDIR`, so the flow sandbox's kernels live under it). TCP: connect only to the scratch database's port and the mock world's port, no bind; with ABI 6 no abstract sockets or signals outside its own processes. So it cannot open the mock world's admin token file (`VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`), `/proc/<pid>/environ` of the worker, or anything else of the worker's user. In `http` mode the child fails closed without Landlock ABI 4 (`SandboxUnavailable: landlock`); with the in-process world (CI, tests) it runs unconfined on such a kernel, holding no secret. Residual: Landlock TCP rules are per port, not per host; descriptor counting (`/proc/self/fd`) is unavailable in the child, so the flow runs' `fd_budget` guard does not apply there (the child is one short run). Test: `tests/flow_scenarios/test_child_confinement.py`. The child reads the scenario from the run's commit and checks its SHA-256 against the row. Runs of one request run one after the other.

**CI and local:** `make flows-scenarios` (in `make check`, CI job `flows:scenarios`) runs every scenario of the working tree (`WorkingTreeRepository`, environment `CI`, printed, never stored) on the server `check_server()` picks, in the order of the pytest conftests (AN-133):

1. `VIBESOAR_TEST_DATABASE_URL` (CI, the merge queue);
2. else the scenario server (`VIBESOAR_SCENARIOS_SERVER_URL`, through `resolve_server()`; its refusals, `ProdServer` or `NoScenarioPassword`, are final);
3. else `VIBESOAR_DATABASE_URL` from the environment or `.env`, so a fresh clone with `cp .env.example .env` needs nothing more. Local development only: the variable must be set (its built-in default never counts), the profile `local` (`VIBESOAR_ENVIRONMENT=local`, or unset with a loopback web origin) and every libpq host a loopback one. The command then prints one line, `scenario server: VIBESOAR_DATABASE_URL (local development only; ...)`, without URL, host, user or password. A database that is not local development is refused: `FAIL scenarios: ScratchUnavailable: NoScenarioServer (VIBESOAR_DATABASE_URL is not local development)`.

`make notebooks-test` takes its server the same way. The worker's own scenario runs (`execute_runs`, the compose worker) never use this order: they keep `resolve_server()` without a default (LR-8). Tests: `tests/flow_scenarios/test_check_server.py`.

```
$ make flows-scenarios
ok   cmdb-service-context / incident-on-a-known-host
...
20 of 20 scenarios passed (environment CI)

# the same after dropping the IP evidence from the legacy flows/defender-xdr/flow.ipynb:
FAIL defender-xdr / credential-stealer
     xdr-alert: mismatch [entityRefs]
```

**The HTTP mock world (LV-010, wired in LV-020).** `scenarios.HttpWorld` implements `ScenarioWorld` over `vibesoar_connectors_mock.remote.WorldAdmin`, with the scenario credential only (`WorldAdmin.for_scenarios()`, `mock-world/scenario-token`: TEST tenants it created, never PROD; LR-6), and reads each tenant with the tenant's own product tokens: it creates a TEST tenant (`POST /_world/tenants`, inventory baseline, generated signals off), injects (`POST /_world/{tenant}/inject`; an unknown product is `UnknownProduct`, an unreachable world `WorldUnavailable: <class>`), deletes it, and returns the remote clients bound to the tenant as `Tenant.sources()` and `register_products`. `scenario_world()` picks it when `VIBESOAR_DEMO_CONNECTORS=http` (the compose stack), else `InProcessWorld`; the child process (`_child`) and `python -m vibesoar_worker.flows.scenarios run` use it. A child gets `VIBESOAR_DEMO_CONNECTORS`, `VIBESOAR_MOCK_WORLD_URL` and `VIBESOAR_DEV_SECRETS_FILE` (`WORLD_ENV`), never the database URL and never the admin token's file (`VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`). The mock world runs on real time; the scenario inputs lie in the past (2026-10-28), so a tenant serves them at once. In compose the scratch databases live on the ephemeral `scenario-db` service: the worker logs in as `vibesoar_scenarios` (`CREATEDB`, `CREATEROLE`, `ADMIN` on the schema's group roles, created by the service's start script; no superuser), with a password generated by the `scenario-db-secrets` init service (`python -m vibesoar_worker.flows.scenarios db-secrets`, `vibesoar_connectors_mock.devsecrets.ensure_scenario_db_secrets`) into a volume of its own that only the worker and `scenario-db` mount; the server's bootstrap superuser password is generated there too and given to no service.

## Shadow runs (`shadow.py`, ADR 0015 level 3)

While a shadow run is `running` (`startFlowShadowRun`), `FlowRunner.run` offers every **recorded, successful PROD run** of its flow (the intake's `FlowNormaliser`, the enrichment's `FlowServiceLinker`) to `shadow.TAP` after it has recorded it: PROD's own outcome is final before the tap sees it.

- **Never slows or fails PROD:** the tap reads which flows have running shadow runs at most every `VIBESOAR_FLOWS_SHADOW_REFRESH_SECONDS` (10) with a 1 s budget, hands a matching batch to a background task on the same loop and returns; at most `..._QUEUE` (2) batches wait per process (more are dropped), one candidate runs at a time with `..._RUN_TIMEOUT_SECONDS` (120); every error is caught and logged with its class only. `VIBESOAR_FLOWS_SHADOW_ENABLED=false` switches it off.
- **The candidate** runs its commit (hashes checked) on the same batch with PROD's parameters, **no lookups**, and at most the **PROD run's classification cap** (never the cap its own notebook declares), not recorded in `flow_runs`; its output is compared and dropped: no signal, entity, section or log line (LR-2).
- **A second admin starts it** (LR-2, API): not the author, a contributor since PROD or the deployer, like the promotion.
- **Never at PROD's expense** (LR-7): one candidate at a time, each with its own memory limit (`VIBESOAR_FLOWS_SHADOW_MEMORY_MB`, 1024), and only while fewer than `..._MAX_PROD_RUNS` (2) recorded PROD runs are in flight in the process and more than `..._FD_RESERVE` (512) descriptors are left (PROD's reserve is 128, so candidates are refused long before PROD); otherwise the batch is dropped and counted in `vibesoar_flows_shadow_dropped_total{reason}` (`queue_full`, `prod_busy`, `fd_budget`). Dropped batches do not count towards the run.
- **Record by record:** each batch item's outcome (signal record, or status and reason code), each emitted entity, each context section: `same`, `changed` (top-level field names counted: `changed: severity, 14`), `new`, `missing`.
- **Published once, coarse (LR-2).** The totals add up on the `shadow_runs` row while the run runs, but the API shows none until it is `completed` and the log has none; at completion they are replaced by their order of magnitude (`coarse`: 0, 1, 10, 100, ...; `changed: severity, 10` means 10 to 99), a failed run keeps no counts, and a candidate's own failure is only `CandidateFailed: failed` or `CandidateFailed: timed_out` (no exception name, cell or line). **What remains of the channel:** the candidate still sees the raw PROD batch (that is what a shadow run is for) and still chooses its output, so a completed run can carry at most about 4 counts × log2(7) ≈ 11 bits plus, for each of the about 20 schema field names, "unchanged" or one of up to 6 magnitudes ≈ 20 × 2.8 ≈ 56 bits, plus about 2 bits in how it ends: **roughly 70 bits per completed run**, once, at its end (before the fix: tens of bits per batch, readable after every batch, the cap of its own choosing and PROD lookups, started by the author alone). Every run is started by a second admin, audited (`flow.shadow_run_started`), one at a time per version. Lookups for candidates, behind an explicit approval by a second admin, need a contract change (`ShadowRunCreate`, `ShadowRun`); until then an enrichment candidate's shadow run mostly shows `missing`.
- **Ends:** `completed` after the planned batches; `failed` with `CandidateFailed: <summary>`, `Timeout`, `CandidateLeftTest`, `ProdVersionChanged`, or `NotEnoughBatches` after `VIBESOAR_FLOWS_SHADOW_MAX_AGE_HOURS` (24, `vibesoar.flows.content_tests_expire`). A disabled flow sends no PROD batches.

## Recorded shadow runs (`replay.py`, LY-020, LAYERS L8, ADR 0019 section 3.7)

A shadow run started with `recorded: {from, to}` (at most 7 days back, never in the future) takes its batches from **Bronze** instead of the next live PROD polls, so a quiet source no longer delays promotion. The API inserts the `running` row with `recorded` and its window, audits `flow.replay_started` and queues `vibesoar.flows.replay`; the live tap never takes a recorded run (`shadow.active_shadows` leaves them out).

- **Read:** at most `batchesPlanned` (50) batches of the flow's source in the window, oldest first, through the layer backend's `read_batches` (`replay.backend_for`: the built-in store now, an external backend once LY-022 activates one). A batch is one commit of the intake (same `received_at`); an id stored twice is read once. Every row is **re-hashed** and every sealed hour it falls in is checked against its **seal** before the first batch is returned (LG5).
- **Rebuild:** each row becomes the `ConnectorEvent` PROD got (transport id, kind, time, entity ids, canonical payload). Rows whose payload the byte budget dropped cannot be replayed; they are left out and counted (`itemsWithoutPayload`).
- **Run both versions** in the sandbox on each batch: the **PROD version as the reference** (stored signals cannot serve, the intake has cleaned them) and the candidate, both with PROD's parameters, **no lookups**, not recorded in `flow_runs`; the candidate at the PROD version's classification cap. PROD comes first exactly as for the live tap (`shadow.pressure`, `shadow.candidate_limits`): one replayed batch at a time per loop, its own memory limit and descriptor reserve, and a batch waits at most `VIBESOAR_FLOWS_SHADOW_RUN_TIMEOUT_SECONDS` for PROD to have room (`ShadowDropped: prod_busy` otherwise).
- **Compare and drop:** `shadow.snapshot`, `shadow.compare` and `shadow.record_batch`, as for live runs: `same`, `changed` with field names, `new`, `missing`, published once and coarse at completion (LR-2). Nothing reaches a signal, an entity, a work item or a log line.
- **Ends:** `completed` once every read batch is compared (fewer than planned when the window holds fewer), `failed` with `bronze_integrity`, `NoRecordedBatches`, `NotRecorded`, `ReferenceFailed: <status>`, `CandidateFailed: <status>`, `Timeout`, `CandidateLeftTest`, `ProdVersionChanged` or `ShadowDropped: <reason>`. Exactly one `flow.replay_finished` audit record per run: window, status, batches planned, read and compared, items replayed and without payload, never the exact comparison counts. A second job for the same run does nothing.
- **The integrity stop:** a tampered row or a changed sealed hour raises `bronze_integrity` before anything runs; the run fails with no counts, and `bronze.integrity_failed` (source, hour, check) and `flow.replay_finished` are audited in the same transaction.
- **The gate** counts completed recorded runs within their window and lists them as recorded (`vibesoar_policy.content_tests.shadow_check`, `recordedShadowRunIds`).

## Reprocessing (`reprocess.py`, LY-020, LAYERS L9, LG10)

Bronze items the PROD version **rejected** are sent through the intake again with the **current** PROD version, after four-eyes: a `platform_admin` requests it with a justification (`requestFlowReprocess`, BD-001: no work item), a `soc_lead` who is not the requester approves it, and the approval queues `vibesoar.flows.reprocess` with the run (`tasks.py`), which runs `reprocess.execute`:

- **Once:** the run is claimed `approved` → `running` in one conditional update; a retried or duplicate job does nothing.
- **Re-checked:** PROD still runs the version the request named (enabled, the source's only PROD flow) and the window still lies within the retention of unlinked items; otherwise `prod_changed` or `window_outside_retention`, and nothing is read.
- **Only rejected items of this flow, only in the window:** the window's batches are read page by page through `replay.read_window` (re-hashed, seals checked); only rows with outcome `rejected` decided by this flow (`step: flow`, not the intake's own checks), never canary rows, are selected. Rows without payload are counted, not selected.
- **Through the intake:** chunks of `VIBESOAR_SIGNALS_MAX_BATCH` go to `SignalIntake.ingest(..., reprocessed=True, approved_flow=(flow, version))` with the time each item was first received: the approved PROD version decides, the intake's checks apply unchanged, new signals get origins marked `reprocessed` (late in the lineage) and are correlated by the normal rules. Nothing is written to Bronze again, no cursor moves, and the hour counters keep their larger value (`CounterMode.MAX`).
- **Every chunk by the approved version (ADR 0019 3.7):** PROD is re-checked per chunk, not only at the start. If the built-in normaliser decided a chunk (the flow was disabled or rolled back during the run) or another version did (one was promoted), the intake refuses it before its transaction (`ProdChanged`: no signal, no origin) and the run fails with `prod_changed`; the chunks before it stay stored, each with its `reprocessed` origin of the approved version, and the `flow.reprocess_finished` record carries their counts. So no reprocessed signal is ever stored without an origin or by a version the SOC lead did not approve.
- **No duplicates, never a rewrite:** signal ids derive from the source and transport id, so an item already stored (a later re-read, an earlier reprocess of the same window) is a duplicate; a second reprocess of a window stores nothing. A stored signal is never changed or deleted.
- **Counts** (`itemsSelected`, `signalsStored`, `duplicates`, `rejectedAgain`, `batches`) are saved on the run after every chunk; the end is `finished` or `failed` with a code (`bronze_integrity` with a `bronze.integrity_failed` record; the chunks before it were verified and stay stored). One `flow.reprocess_finished` audit record carries the counts, the window and the justification; no activity entry (no work item).
- *Residual:* the flow normaliser caches the active PROD version for 10 s; a reprocess started within seconds of a promotion may still see the old version decide its first chunk, which the per-chunk check refuses (`prod_changed`, nothing stored): request it again. A run whose worker dies stays `running`.

## Tasks (queue `flows`)

`vibesoar.flows.test_version` (queued by sync), `vibesoar.flows.test_pending` (every minute), `vibesoar.flows.run_test_pipeline` (queued by deploy) and `vibesoar.flows.test_pipeline_periodic` (every 15 min), `vibesoar.flows.automations` (every 10 s), `vibesoar.flows.run_scenarios` (queued by the scenario-run routes) and `vibesoar.flows.content_tests_expire` (every 5 min: lost scenario runs, quiet shadow runs).

## CLI

`uv run python -m vibesoar_worker.flows test [NAME ...] [--root flows]`: the gate of `make flows-test` (in `make check`), `make flow-test NAME=<flow>` and CI `flows:test`. It tests the working tree, so authors see the result before committing; the sync tests the commit again.

## Wiring outside this module (the KN-014 contract commit)

- `signals.intake` calls `normalise` through `asyncio.to_thread`, so a flow run never blocks the worker's event loop.
- `enrichment.pipeline.EnrichmentService` takes a `service_linker`; `enrichment.runtime` passes `FlowServiceLinker`.
- `apps/api` declares `vibesoar-knots-sdk`; `licenses-allowlist.toml` knows the `Apache 2.0` spelling (asttokens).
- `VIBESOAR_FLOWS_REPOSITORY` in `.env.example` and in compose for the API and the worker, with the repository mounted read only at `/flows-repo`.

## Security review fixes (LR-2, LR-3, LR-7, LR-8, LR-15)

| Finding | Where | Tests |
|---|---|---|
| LR-2 shadow candidates | `shadow.py` (PROD cap, no lookups, coarse publication once, coarse failure), `runner.py` (`cap`), API four-eyes and masking | `tests/flow_scenarios/test_shadow_review.py`, `test_shadow.py`; API `test_review_gate.py` |
| LR-3 a second flow per source | `normaliser.py`, `enrichment.py` (neither of two runs); API sync, enable, promote, canary definitions | `tests/flow_runs/test_held_batches.py::test_two_flows_for_one_source_run_neither`; API `test_review_gate.py` |
| LR-7 a failed run lost its batch | `signals/intake.py` (`BatchHeld`, `SourceHold`), `normaliser.py` (`normalise_or_hold`), `shadow.py` (pressure) | `tests/flow_runs/test_held_batches.py`, `test_shadow_review.py` |
| LR-8 the scratch server | `scenarios.py` (`resolve_server`, `scratch_database`, `sweep_scratch`), `tasks.py`, compose `scenario-db`, `scenario-db-secrets` | `tests/flow_scenarios/test_scratch_server.py`, `tests/canary_runs/test_compose_reset.py` |
| LR-15 the scenario gate | `vibesoar_policy.content_tests.MIN_SCENARIOS`, API scenario diff | `packages/policy/tests/test_content_gate.py`; API `test_review_gate.py` |
