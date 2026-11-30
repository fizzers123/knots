# Topology (`vibesoar_api.topology`, GP-011)

`GET /api/v1/topology` (`getTopology`, model `vibesoar_contracts.topology.Topology`): the live
version of the pitch's star. KNOTS in the centre, one node per configured connector or signal
source, the totals that show the scale, and a live strip of the latest connector calls and
flow runs. The web page is `apps/web/src/admin/TopologyPage.tsx` (`/admin/topology`).

## Who

`flow.read` **and** `canary.read`: `platform_admin`, `soc_lead`, `auditor` (activated roles,
`Principal.roles`). Everyone else gets `403 forbidden`, before any health check starts. Read
only: no audit record, no activity entry (nothing changes, and no sensitive data is read out).

## What leaves the route

Connector ids, products, capabilities, the action catalog (action ids, titles, risk classes),
query kinds, flow ids and versions, states, counts, run ids, times and durations, the audit
chain head (sequence number and hash). **Never** a work item id, a title, a person, a target,
a parameter, a context section's data or any other record value (NFR-04, NFR-07); the API
tests assert it for every reading role.

## Where every number comes from

| Figure                       | Source                                                                                                                                                                                                                             |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Nodes                        | the API's connector registry (`actions_api.runtime`: description, actions, query kinds) and the signal sources (`signals.sources`); the staff portal (`portal`) is KNOTS itself and no node, its signals still count               |
| `health`                     | the registry's runner status: circuit breaker plus a health check (`probe.py`); `checkedAt` is when that check finished                                                                                                            |
| `intake`                     | `signal_stats()` health of the last 24 h, and the intake's cursor (`signal_source_cursors.updated_at`, written on every successful poll, every 5 s): older than 30 s is `degraded`, older than 5 min `down`                        |
| `state`                      | the worse of `health` and `intake`                                                                                                                                                                                                 |
| `simulated`, `connectorMode` | the connector configuration (`VIBESOAR_DEMO_CONNECTORS`: `http` → `simulated_world`, `mock` → `simulated_in_process`, otherwise `configured`)                                                                                      |
| Calls in 24 h                | action runs that reached the connector (`running`, `succeeded`, `failed`) plus context sections it answered (`ok`, `degraded`; `unavailable` means nothing was asked)                                                              |
| Last contact                 | the newest of the intake's last poll, the last action run, the last context fetch and the last health check the product answered (`ok`)                                                                                            |
| Signals 24 h / 7 d           | `signal_stats()` (hour buckets, and the last 7 day buckets), the sources dashboard's figures with its masking of small counts                                                                                                      |
| Errors 24 h                  | failed action runs, degraded context fetches, items rejected at the intake                                                                                                                                                         |
| Entities                     | `entities.sources` (unnested), by kind; `edges` by kind                                                                                                                                                                            |
| Flows                        | `flows.source_id` = the node, the PROD version (`in_prod`/`degraded`), PROD runs in 24 h, the newest finished canary of that version                                                                                               |
| Totals                       | counts of `tickets` (by type), `flow_runs` (PROD), `action_runs`, `automation_runs`, `canary_runs`, the audit head (`seq` is gapless from 1, so it is the count)                                                                   |
| Live strip                   | the newest PROD flow runs and canary runs (with run ids), the newest action run per action and outcome and context fetch per connector, kind and outcome (from `topology_counts()`), one poll per source; newest first, at most 60 |

Work items tagged `testing` (canaries, rehearsals) and whatever ran on them count nowhere
(`vibesoar_policy.testing`).

**Counts across row level security.** `tickets`, `action_runs`, `automation_runs` and
`ticket_tags` are filtered per person; a platform admin sees no work item at all. Their counts
come from `topology_counts(since)` (migration 0018), a `SECURITY DEFINER` function modelled on
`signal_stats()`: fixed aggregate statements, `SET search_path = public, pg_temp`, `EXECUTE`
for `app_rw` only (revoked from `PUBLIC`), `testing` items excluded, counts per ticket type,
per action and status, per connector, section kind and status, never a row. The owner reads
the four tables through SELECT policies that hold only while `vibesoar.topology_counts` is
`on`, which the function sets around its one query and clears before it returns; the
policies name the owner role, so the setting gives `app_rw` nothing. The API never switches
to system scope: the caller's row level security stays as it is for the whole request (tested
in `apps/api/tests/topology/` and `packages/db/tests/test_topology_counts.py`). Because the
function returns aggregates only, the live strip shows action runs and context fetches as
"the newest one per action (or section) and outcome", without run ids or durations.

## Health checks (`probe.py`)

Nothing else in the API calls `health()`, so `GET /connectors` only shows what the circuit
breaker saw. A read of the topology starts a health check of every connector whose last
check is older than 15 s, in parallel through the runner (its timeout, breaker and redactor),
and waits at most 2 s; a slower check finishes in the background and the next read shows it.
However often the page polls, each connector is checked at most once per 15 s and API
process. A product that fails is `down` at once; five failures in a row open its circuit
(`circuit_open`), and the breaker's half-open trial closes it again when the product answers.
Stopping the mock world therefore turns the connector nodes `down` within about 20 s and the
signal sources `degraded` within about 35 s: measured on an isolated stack after a live reset,
every one of the 19 nodes was no longer `ok` 27 s after `docker compose stop mock-world` (page
polling every 5 s); after `start` the connectors were `ok` again after about 27 s (the
breaker's half-open trial) and the sources back to their earlier state after about 65 s.

## Query budget

About 20 statements per read, all aggregates or `LIMIT`ed: three `signal_stats()` calls,
flows and versions, PROD runs grouped, the newest canary per flow version, entity and edge
counts, cursors, the audit head, one `topology_counts()` call and two for the live strip.
The page polls every 5 s while it is open.

Tests: `apps/api/tests/topology/` (every role, counts against the database, no record values,
the caller's scope never changes, live health and the circuit, the intake's staleness, the
simulated label, the live strip).
