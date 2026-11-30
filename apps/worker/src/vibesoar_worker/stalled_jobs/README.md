# The stalled-job recovery (`vibesoar_worker.stalled_jobs`, FT-092, NFR-12)

A worker that is killed while it runs a job (`docker compose up --force-recreate worker` in `make demo-reset`, an out-of-memory kill, a lost node) never finishes it. The job stays `doing` and keeps its `lock`, so procrastinate never fetches another job with that lock. FT-030 step 2c's slot run found it twice in three resets: a `vibesoar.signals.poll` left `doing`, and no source was polled again.

The periodic task `vibesoar.stalled_jobs.recover` (queue `maintenance`, every 15 s, its own lock and queueing lock) asks procrastinate which jobs are stalled (`JobManager.get_stalled_jobs`): the `doing` jobs of workers whose heartbeat is older than **30 s** (`HEARTBEAT_MAX_AGE_SECONDS`, procrastinate's `stalled_worker_timeout`; the worker sends one every 10 s), or of workers already pruned. Each one, by its id:

| The stalled job's task | Outcome |
| --- | --- |
| idempotent (`IDEMPOTENT_TASKS`: `vibesoar.signals.poll`, `vibesoar.detection.poll`, `vibesoar.suppressions.sweep`, the recovery itself) | `retried`: back to `todo` with one more attempt |
| idempotent, and its queueing lock already has a waiting job (the next periodic run, deferred while it was stuck) | `superseded`: finished `failed`, so the waiting run takes the lock (a `todo` copy beside it is refused by the queueing lock) |
| anything else (action runs, playbooks, notebooks, ...) | `failed` and logged as a warning: it may have acted half-way, so a person or its idempotency key decides, never a blind rerun |

Deny by default: a task is retried only when it is listed. A new periodic task whose run reads its work again from the database may be added to the list, with the reason next to it.

After a recreated worker, signal intake runs again at most about 45 s after the new worker started (30 s heartbeat age, then the next 15 s tick). No change to `scripts/demo_reset.sh` is needed.

Logs (`stalled_jobs.recovered`) and the counter `vibesoar_worker_stalled_jobs_total{outcome}` carry job ids, task names and the outcome only, never a job's arguments.

Tests: `apps/worker/tests/stalled_jobs/` (the in-memory connector, and a scratch PostgreSQL database with procrastinate's schema for the reset scenario: the stalled poll blocks the next one until the recovery).
