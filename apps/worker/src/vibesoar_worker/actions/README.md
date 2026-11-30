# Action engine (`vibesoar_worker.actions`)

The worker side of the action engine (VS-016): the task `vibesoar.actions.execute_run`
executes a run through its connector, with retries and exponential backoff (2, 4, 8, 16 s,
at most five attempts, `tasks.py`). `ActionService` (`service.py`) claims a run in one
conditional update (`queued -> running`), so a run executes at most once; the four-eyes and
blast-radius checks, idempotency and the one audit record and activity entry per action live
there. The HTTP side is `vibesoar_api.actions_api`.

## An analyst's run never waits behind periodic work (AN-101)

On knots-test a dry run of `mail.block_sender` waited 54 s in the queue behind about 25
periodic jobs (the decision notebooks, `canary.watch` twice, one of them 26 s): one loop,
concurrency 1, every job priority 0. Now:

| Part | What | Worst case for a run |
| --- | --- | --- |
| priority | `tasks.PRIORITY` (100) on the task and in the API's deferral (`vibesoar_api.kernel.queue.ACTION_RUN_PRIORITY`); periodic jobs keep 0. Procrastinate fetches the highest priority first | alone: the one job running when the run was deferred (the longest job, 26 s) |
| actions loop | `loop.run_worker_loops`: a second procrastinate worker in the same process for the `actions` queue only, one run at a time, LISTEN/NOTIFY with a 1 s poll as the backstop | the action run already running in that loop, never periodic work |

Both together: a run starts at once while the actions loop is idle; behind another run it
waits for that run; the main loop takes it first among its waiting jobs when it is free
first. Up to two runs can execute at once in one process (one per loop), as with two worker
containers; the conditional claim keeps each run to one execution.

The API (`vibesoar_api.kernel.queue`) and the worker (`tasks.defer_execution`) share one
definition of the task, queue, queueing lock `action-run:<id>` and priority; the API's
`tests/kernel/test_action_runs_first.py` pins them equal.

**Lifecycle.** A stop signal stops the main loop; the actions loop then stops after its
running job (procrastinate's graceful stop on cancel). A loop that ends on its own (a failed
heartbeat or listener) stops the other and raises `WorkerLoopStoppedError`, so the process
exits non-zero and the container restarts. Each loop registers and heartbeats as its own
procrastinate worker, so the stalled-job recovery (`vibesoar_worker.stalled_jobs`) sees both.
Each also runs procrastinate's periodic deferrer; `procrastinate_periodic_defers` gives each
tick to one of them, as for two worker replicas.

The worker's start (`vibesoar_worker.__main__`) calls `run_worker_loops` with the
configuration middleware, so every job of both loops runs under one configuration snapshot
(AN-049).
