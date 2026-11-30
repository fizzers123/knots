# kernel

Shared API kernel: errors, the database session, the principal, events, the queue and
the contract route decorator. Feature modules import from here.

## The request's session commits before it answers (AN-066)

- `db.get_session` is the request's transaction: it commits when the route succeeds and
  rolls back otherwise. Every `Depends(get_session, ...)` declares `scope="function"`
  (`db.SessionDep`, `db.SESSION_SCOPE`); `authz.rls.get_authorized_session` takes it so and
  is taken so (`authz.rls.AuthorizedSessionDep`).
- With the function scope FastAPI ends the dependency after the route returned and its
  answer was serialized, before the first byte is sent (`fastapi.routing.request_response`:
  the function-scoped exit stack closes around `await f(request)`, before
  `await response(scope, receive, send)`). So a 2xx leaves only once its change, with its
  outbox event (its audit record and activity entry), is committed, and a read on another
  connection right after it finds the change.
- A commit that fails there answers 500 with the generic error body (`security._unhandled`:
  no SQL, no constraint, no exception text; its log line names the exception class only),
  and the whole transaction, outbox event included, is rolled back (NFR-06, NFR-15).
- Routes that commit before they return (VS-012 review M2, BD-011, BD-012, AN-064's
  `suppressions.routes.committed`) keep doing so; the closing commit then has nothing left.
- **Startup check** (`session_scope`, installed by the kernel's discovery hook into the
  app's lifespan): the app refuses to start while any route reaches `get_session` without
  the function scope. FastAPI keys its dependency cache by scope, so such a route would get
  a second session that commits after the answer, and split its transaction. The error
  names the operation id, the method, the path and the dependency path.
- Tests: `tests/kernel/test_commit_before_answer.py` (every changing contract route through
  the whole app with the production session; the seeded 2xx subset; the failed commit),
  `tests/kernel/test_session_scope.py` (the dependency trees and the startup check).

## Action runs go first (`queue`, AN-101)

- `defer_with_procrastinate` inserts the worker job of an action run in the request's
  transaction, so the job exists exactly when the run does, with the queueing lock
  `action-run:<id>` (`action_run_lock`) and `ACTION_RUN_PRIORITY` (100). Procrastinate's
  fetch takes the highest priority first; every periodic job has its default 0, so no
  backlog of periodic work stands in front of a run or its dry run (NFR-12, NFR-16).
- The worker runs the `actions` queue in a loop of its own as well
  (`vibesoar_worker.actions.loop`), so a run does not wait for the periodic job that is
  running either.
- The worker's own deferral (`vibesoar_worker.actions.tasks.defer_execution`) uses the same
  task, queue, lock and priority. `PERSON_WAITS_PRIORITY` (50) is for the other jobs a request
  defers and a page then polls: above periodic work, below the action runs.
- Tests: `tests/kernel/test_action_runs_first.py` (the API's and the worker's definitions
  pinned equal; on a scratch database, after a backlog of every periodic task, each deferral
  is the next job fetched and starts in its own loop while the main loop is busy; a rolled
  back request leaves no job). The wait under a homelab-like periodic load is the benchmark
  `tests/kernel/test_action_run_latency.py` (`make py-bench`).
