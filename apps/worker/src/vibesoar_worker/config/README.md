# `vibesoar_worker.config`: the active configuration versions in every worker process (CF-021, AN-049)

The same loader as the API (`core/` is a byte-for-byte copy of `vibesoar_api.config_runtime.core`; see that module's README for the checks, the states and the settings). Every domain of the registry is loaded the same way (FT-040: `sla` next to RBAC; a job binds every loaded version). What is the worker's own:

| Part | Where | What |
| --- | --- | --- |
| Runtime | `runtime.py` | `WorkerConfigRuntime.from_database_url(url)`: the loader as a `worker` process, `start()` (the first load), `run(stop)` (poll, flush, sweep), `ready()` and `health()` for `/readyz`, `unavailable()` for the metrics |
| Per-job snapshot | `runtime.py` | `middleware`, a Procrastinate `worker_middleware`: every job runs under one snapshot (`active_policy()` is the loaded version for the whole job). A job is refused (`ConfigUnavailableError`, reason `config_unavailable`) only when a domain it needs has nothing loadable (AN-049, below) |
| Needs | `needs.py` | `NEEDS`: the scoped domains each task reads, by task name, with the reason per task. Not listed: every domain (fail closed) |
| Scope | `scope.py` | `SCOPED` (`sla`, `compliance`, `privacy`, `insider`: the API's list, a test checks it), `blocking(snapshot, rbac, needs)` |
| Retry | `retry.py` | `install(app)`: every task's retry strategy wrapped in `RefusalRetry` |
| Metrics | `metrics.py` | `vibesoar_worker_config_domain_unavailable{domain}`, `vibesoar_worker_config_refused_jobs_total{domain,task}` |
| `policyVersion` | `stamp.py` | A `before_flush` hook: inside a job's snapshot every new outbox event gets the snapshot's label (always overwritten). Outside a job it does nothing |
| Readiness | `vibesoar_worker.health` | `HealthState.config` and `HealthState.config_health` (below) |

The module registers no task; importing it installs the `policyVersion` hook.

## Degrading by domain (AN-049, NFR-12, ADR 0017 G16)

Before AN-049 one domain with nothing loadable refused every job. Now:

- **RBAC** with nothing loadable: no job runs, as before. `/readyz` answers 503 `{"status":"config_unavailable"}`.
- **A scoped domain** (`sla`, `compliance`, `privacy`, `insider`) with nothing loadable: only the jobs whose `NEEDS` entry names it are refused. Every other job runs, with the domain **fenced off** (`activate(snapshot, fence=True)`, `vibesoar_policy.config.fence`): if it calls `active_sla()`, `active_compliance()`, `active_privacy()` or `active_insider()` anyway, the reader raises, the job is refused at that point and retried. So a declaration that is too small fails closed; it never reads the sources of before (the `sla_policies` table, the compliance data directory). `/readyz` stays 200: `{"status":"degraded","configDegraded":["sla"]}`.
- **An unscoped domain** (`connectors`, `detection`, `response`) with nothing loadable: every job is refused, as before, until its consumers are scoped too. `/readyz` answers 503 `{"status":"config_unavailable","configUnavailable":["connectors"]}` (every domain that is down, except RBAC).
- **A task not in `NEEDS`** needs every domain: it is refused while any domain is down.

The API's requests do not fence (`activate(snapshot)`, `fence=False`): its routes answer 503 for a domain that is down (FT-093), and its behaviour is unchanged.

**What the jobs need** (checked by hand per task, 2026-11-21; the reason is next to each entry in `needs.py`): 62 task names: the tasks of the 25 job modules (the attachment scan under two names; `silver_records.tasks`, which its package imports only when the Silver wiring runs, is imported by `retry.import_tasks` first) and Procrastinate's clean-up (two names). 32 need nothing scoped, 29 need `sla` (they open work items, start clocks or set due dates: detection, signal intake, canaries, Silver batches, enrichment, CTI advisories, vulnerability priority, playbooks, the decision points of `ticketing`, the content tests and scenarios), 1 needs `insider` (the retention sweep). No worker job reads `compliance` or `privacy`: `test_no_worker_job_reaches_the_compliance_or_privacy_readers` walks every import of every job module. Ending insider reveals and action runs keep running in an outage.

**Retries.** `retry.install(app)` (called by `__main__`) wraps every task's strategy:

- a refusal (`ConfigUnavailableError`, before the job ran or from a fenced reader) is retried while the domain is down: after 5 s, doubling, at most every 300 s, with no attempt limit. A refused job is never lost;
- every other error goes to the task's own strategy, unchanged;
- every task is registered before it is wrapped (`import_tasks`);
- a periodic task is not retried for a refusal: its next scheduled run is the retry.

**Refusals raise the job's attempt count.** Procrastinate's `retry_job` adds one to `attempts` for every retry, and the decision cannot change that. So a task with its own `max_attempts` (the action runs, the playbooks, the attachment scan, the Silver batches) has refusals counted against its own limit. Avoiding that would need a counter of our own; it is not built.

**A job that catches every error** sees the fenced reader's `ConfigDomainUnavailableError` like any other: it then fails closed for that part (it has no value to decide with), and the refusal is not counted or retried. Only the readers above are fenced; a confined child process (`flows.confine`) binds no configuration at all, as before AN-049.

**Logs and metrics** carry domain ids, task names and a stage (`before_run`, `fenced_read`), never a job's arguments (NFR-15): `config.job_refused`, `vibesoar_worker_config_domain_unavailable{domain}` (1 per domain down, RBAC included, read at scrape time), `vibesoar_worker_config_refused_jobs_total{domain,task}`.

## Wiring

`python -m vibesoar_worker` starts the runtime after the database role check, sets `HealthState.config` and `HealthState.config_health`, adds the runtime to the metrics collector, installs the retry strategies, runs the loader next to the queue and passes `worker_middleware=[config.middleware]` to `run_worker_async` (`__main__.py`).

## Shadow evaluation in the worker

`shadow_decide` (from `core.context`) is available to every policy call a job makes. Today's worker modules call no `can()`; their automation and routing calls (`standing_roles`, `automation_mode`) are wired to it by their own modules.

## Tests

`apps/worker/tests/config_loading/`: the core copy is identical to the API's, a job runs under one snapshot, no job runs without a loadable version, events of a job carry `policyVersion`, `/readyz`, and the worker loader against a scratch database (`test_worker_runtime.py`); per scoped domain, a job that needs it is refused and retried through procrastinate (the in-memory connector) while a job that does not need it runs, an undeclared job is refused while any domain is down, an unscoped domain refuses every job, each reader raises inside a job with its domain down and reads normally otherwise, the retry rule, `/readyz` and the metrics (`test_domain_scope.py`).
