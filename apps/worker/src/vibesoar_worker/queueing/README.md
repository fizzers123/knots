# The quiet queueing lock (`vibesoar_worker.queueing`, AN-088)

A queueing lock keeps at most one job of a kind waiting. Procrastinate enforces it with the unique index `procrastinate_jobs_queueing_lock_idx_v1` (`queueing_lock` `WHERE status = 'todo'`) and turns the index's refusal into `AlreadyEnqueued`. PostgreSQL still writes an `ERROR: duplicate key value violates unique constraint` line for every refusal. On knots-test (2026-11-25) that was about 1,000 lines an hour from `detection-poll` (every 2 s) and `signals-poll` (every 5 s): while one poll runs, the next one waits, and every tick in between was refused. An operator or a SIEM rule reading the database log saw a steady error stream that hid real errors.

## The paved road

Every lock-holding deferral of the worker asks first, in the same statement as the insert, whether a job with that lock waits. It asks exactly what the index refuses: the same `queueing_lock`, `status = 'todo'`. If one waits, nothing is inserted and nothing is logged by the server.

| Caller | Path | When a job waits |
| --- | --- | --- |
| periodic schedules (`@app.periodic`), procrastinate's deferrer | `QuietJobManager.defer_periodic_job` | `AlreadyEnqueued`, as before; the deferrer logs its `skip_periodic_task_queueing_lock` debug line |
| on-demand `.configure(queueing_lock=...).defer_async()` of one job | `QuietJobManager.batch_defer_jobs_async` | `AlreadyEnqueued`, with procrastinate's message word for word |
| the CTI triggers in a Silver commit (`cti_indicators.trigger`, `cti_advisories.trigger`) | `defer_in_session` in the caller's SQLAlchemy transaction | `None`: nothing queued |

`create_app` sets `app.job_manager` to `QuietJobManager`, and every `Task.configure` reads it, so no feature module needs to know. A batch of several jobs, a job without a queueing lock and any connector other than `PsycopgConnector` (the in-memory one of procrastinate's tests) run procrastinate's own code unchanged.

**A lost race.** Two deferrers that both find no waiting job both insert. The unique index stays the final guard: one insert waits for the other, is refused, and raises `AlreadyEnqueued` (`IntegrityError` inside the trigger's savepoint) as it always did. There is still exactly one waiting job per lock. Such a race may log one error, never one per tick. Two worker replicas ticking the same schedule at the same second do not race here: procrastinate's `procrastinate_periodic_defers` already gives that timestamp to one of them.

**Behaviour.** Unchanged: one waiting job per lock, a running (`doing`) job never holds back the next tick, and the next tick defers again once the waiting job has started or finished. A skipped periodic tick leaves no `procrastinate_periodic_defers` row, as the refused insert did when it was rolled back.

## Procrastinate

The module takes procrastinate 3.10.0 as it is, without a patch or fork. It overrides two `JobManager` methods and calls procrastinate's SQL functions `procrastinate_defer_periodic_job_v2` and `procrastinate_defer_jobs_v1`. `tests/queueing/test_procrastinate_pin.py` pins all of it: the version, the methods' signatures, procrastinate's queries, the index's key and predicate (read from the schema), the functions and the composite type. An upgrade fails there, so the code is reviewed again and never stops deduplicating silently.

## Tests

`apps/worker/tests/queueing/` runs against a scratch database with the vendored schema of migration 0003. A database test skips without a server (`VIBESOAR_REQUIRE_DB=1` makes it fail).
- No refusal: the server's own `pg_stat_database.xact_rollback`. Each measurement ends with one marker refusal on the same backend, and the test asserts the exact difference. The control, procrastinate's plain manager, is refused on every tick. Inside the CTI triggers' savepoint a refusal is no rolled back transaction, so the driver's `handle_error` event is the meter there.
- Two concurrent ticks still give one job, 20 rounds. A forced lost race is refused by the index once.
- Each kind of caller sees what it saw before, with no new error or warning log.
- Every task and every periodic schedule resolves `QuietJobManager`, across `app.tasks`.

## One statement for both apps (AN-089)

The job statement lives in `vibesoar_db.queueing`, beside procrastinate's vendored schema, because the API imports `vibesoar_db` but never the worker (VL-5). `DEFER_IN_SESSION` is its SQLAlchemy text, `DEFER_JOB_UNLESS_QUEUED` the same text in psycopg's parameter style (`psycopg_form()`), and the periodic statement asks the same `WAITING_CHECK`. The pin test above covers it through these names; `tests/queueing/test_one_statement.py` checks they are the shared ones. The CTI triggers' `defer_in_session` binds `BACKGROUND_PRIORITY` (0), as before.

The API's eight deferrals run the same statement through `vibesoar_db.queueing.defer_unless_queued` (`packages/db/README.md`, "Quiet deferrals").
