# KNOTS Simple UEBA (`vibesoar_worker.ueba`)

Insider-risk scoring for users (VS-025), shown as **KNOTS Simple UEBA** (SIMPLE S1, formerly "UEBA lite"; the identifiers `builtin` and the weights version `ueba-lite-1` stay). In built-in mode the score is a **KNOTS decision** (SM-010, ADR 0016): KNOTS collects the connector data and the peer groups, and the Decide notebook `capabilities/ueba/decide-ueba-user-risk.ipynb` (it continues the decision flow `simple-ueba`; decision point `ueba_user_risk`, stage `score`, [capabilities/README.md](../../../../../capabilities/README.md)) decides the score; without a flow in PROD, or when its run fails, the Python default in `rules.py` (the same rules) decides. In overlay mode KNOTS imports the scores of an external UEBA product. Either way the result is stored on the user entity in the graph: the score plus a factor breakdown that explains it, and who scored it.

## Mode

The step provider for `ueba` / `detect` picks the mode (`providers.py`): the loaded `connectors` version's (`config/connectors/providers.yaml`, FT-061), before the domain's first activation the `step_providers` row, else `builtin`. A switch is a `wider` line of that domain's impact report, so it needs the owner approval in its promotion gate (`tests/ueba/test_alert_risk.py`).

| Provider | Mode | What happens |
|---|---|---|
| none or `builtin` (the default, version 1) | built in | `Collector` reads the connectors, `scoring.score_all` scores, `store_score` writes. Nothing reads an external product's data |
| `builtin+exabeam` (FT-022) | built in, plus the product's alert risk | as `builtin`, then `external.py` imports Exabeam's alert risk into `attributes.uebaExternal.exabeam`, next to `attributes.ueba`, never blended |
| `exabeam` (an alert-risk product) | `alert_risk` | only `external.py`: KNOTS Simple UEBA does not run, no decision is requested |
| another connector id | overlay | `OverlayImporter` asks that connector for each directory user's score |

A combination with a product that is not an alert-risk product (`builtin+sentinel-ueba`) scores built in and reports the product `degraded`; the `connectors` domain allows a combination on UEBA's `detect` step only (CON4).

## An external product's alert risk (FT-022, `external.py`)

Exabeam's public API scores alerts, not users (FT-021). Its alerts reach UEBA's Gold `ueba.external_risk` (`capabilities/ueba/gold.ipynb`); with `exabeam` among the providers each run reads them (system scope, where the process runs a Gold runtime; there is no legacy path, and the capability switch, which moves KNOTS Simple UEBA's own observations, does not apply) and stores per user `uebaExternal.exabeam` (`ExternalAlertRisk`):

- `score`: the highest risk score of Exabeam's alerts about the user created in the last 30 days, Exabeam's own number unchanged; `priority`: the highest priority among them; `alertCount`;
- `alerts`: at most 20, the riskiest first: id, name, score, priority, time, the number of rules and MITRE techniques, the names of the first three rules;
- `windowDays`, `ruleVersion` (`highest alert risk v1`), `complete`, `computedAt`.

A user without such an alert loses an earlier entry. When the product's Gold is unavailable (no Gold runtime) or degraded (`capability_data.runtime.source_degraded`), nothing is written, the previous entries stay and `exabeam` is in `degraded`; the built-in score is unaffected, and a directory outage does not stop the alert-risk import (NFR-12). Each write or removal is one `entity.upserted` outbox event `{"source": "exabeam", ...}`; an entry that differs only in `computedAt` is not written again. Logs carry counts only (`external_stored`, `external_removed`), never a score or an alert's name.

## Tasks

| Task | Queue | When |
|---|---|---|
| `vibesoar.ueba.score_users` | `ueba` | on demand (`defer_run()`, queueing lock `ueba-run`) |
| `vibesoar.ueba.score_users_hourly` | `ueba` | every hour at minute 17 (Procrastinate periodic task) |
| `vibesoar.decisions.ueba` | `decisions` | the decision task of SM-001; it and the minute sweep decide requests the UEBA run could not |

Wiring follows the action engine: `runtime.add_connector_factory(factory)` registers connectors for the worker process, and tests call `runtime.configure(service)`. The job payload is validated (`ScoreUsersJob`, no fields).

## The decision (built in, SM-010)

One run (`service.py`):

1. **Collect** the observations (below) and cut one **decision context** per user (`context.py`, `UebaContext`): the last 30 days in Zurich time, successful sign-ins per local day (`weekday`, `first`, `last`), places, file activity, HR signals, malware on the own device, the peers' anonymous baselines (at most 30 peers; fewer if the context would pass 60 KiB) and which source was connected. Data, no judgement: which day is off-hours or which place is unusual is the flow's rule.
2. **Request** (`flows.decisions.request`) a decision about `user:<login>` for every user in the graph whose context changed since the stored score: new activity, or the window moved on. The context's SHA-256 is kept in the restricted envelope (`contextSha256`), never in the public attribute, because the context holds the HR signals. An unchanged user is not asked again, so hourly runs do not flood the `decisions` table or the audit trail.
3. **Decide** the requests in the worker (`DecisionRunner`): the enabled PROD version of `simple-ueba` in the flow sandbox, else the KNOTS default (`fallback`, reason `no_flow`). A failed flow run holds the requests (LR-7); the decision task and the sweep retry them and fall back after 3 attempts. If the runner cannot run at all, the task is queued.
4. **Store** each finished decision (`explain.py`). A pending one keeps the previous score; while it is held, the newest finished decision is shown. A failed one (an unusable context) keeps the old score and is logged.

`decision_spec.py` registers the point with SM-001's registry (`DecisionSpec`): the default `ueba_default`, the five factor names, the message keys `ueba.factor.<name>` and `ueba.factor.unavailable` (texts in `apps/web/src/ueba/messages.ts`) and three synthetic users for the TEST pipeline. It is imported by `spec_for` in every process, also the scenario child.

**What KNOTS enforces on a flow's record** (`explain.py`), whatever the flow says:

- The HR factor, and any factor with `needToKnow`, goes into `uebaHr` only. The public score leaves its points out. If a flow forgets `needToKnow: hr` on `hr_signals`, KNOTS still restricts it and judges the public verdict itself.
- The record's `verdict` is the public one (the flow judges it without need-to-know factors); the HR view's verdict is the HR factor's field `verdictWithRestricted`, else KNOTS' rule.
- A factor is `unavailable` when KNOTS knows its source was not connected, not when the flow says so.
- `observed` texts and `evidence` counts are written by KNOTS from the factor's typed fields; a flow writes no free text.

## Inputs (built in)

| Input | Connector (default) | Call |
|---|---|---|
| Users, `department`, `office` | `active-directory` | `fetch_inventory()`, user items |
| Sign-ins | `entra-id` | `fetch_inventory()` (the accounts Entra ID holds), then `query("sign_ins", {"userId", "limit": 500})` per such user |
| Malware on own device | `defender-endpoint` | `fetch_inventory()` (the machine's single logged-on user) and `query("alerts", {})` |
| File activity | first connector answering `file_activity` | `query("file_activity", {"since": "YYYY-MM-DD"})`, items `{userId, day, filesRead}` |
| HR signals | first connector answering `hr_signals` | `query("hr_signals", {})`, items `{userId, kind: notice_period \| role_change, effectiveFrom, effectiveTo?}` |

**Accounts Entra ID does not hold (GP-007).** Not every directory account is synced to Entra ID: privileged on-premises accounts are not (in the live world `da-ops-07` of SEC-INC-48267). Sign-ins are asked only for the directory users whose UPN is in the Entra ID inventory. A user outside it gets `unavailable` sign-in factors (off-hours, unusual location; "No data source available", `complete: false`), is left out of the peers' sign-in baselines, and does not degrade Entra ID: "no such account" is the truth about that account, not an outage. A "not found" for a user Entra ID listed, an error, an outage or an invalid answer still degrades the source. Before GP-007 the first such account made Entra ID answer 404 and the whole sign-in source was reported `degraded` after every live reset.

Connector ids can be set with `UebaSources`. Every payload is validated with Pydantic (`payloads.py`). An invalid payload rejects that whole source. A source that is not connected gives an `unavailable` factor (0 points, `complete: false`). A source that fails also lands in `degraded`, and the other factors are still scored (NFR-12). Only the directory is required. Without it the run stops with `DirectoryUnavailableError`.

## Gold (NB-041)

With the UEBA switch on `gold` (`capability_switches`; read only where the process runs a Gold runtime, `VIBESOAR_CONNECTOR_SOURCE=notebooks*`), `Collector` reads the directory users and Entra ID accounts from Identity's Gold `identities`, and the sign-ins and malware alerts from UEBA's Gold `user_activity` and `activity_reads` (`capabilities/ueba/gold.ipynb`), instead of the products. The rules are today's:

- users and Entra accounts are those of the source's **latest inventory read**, in its order (Gold keeps every account it ever saw, with the read it was last in);
- a sign-in belongs to the directory user of its UPN; only users with an Entra account are judged, at most 500 sign-ins each, the newest;
- a malware alert counts as today (not a false positive; a threat family, or the category `Malware` or `Ransomware` as the product spells it), on a machine of Defender's **latest machine read** whose one logged-on account is a directory user now; the device name is `computerDnsName`'s first label in upper case; every alert of any age the product sent, as its `alerts` answer holds them;
- a source Gold knows is degraded (`capability_data.runtime.source_degraded`: no or a failed latest scheduled read, older than three intervals, or a schema rejection since) is `unavailable` and in `degraded`; the directory raises `DirectoryUnavailableError`, as today.

File activity, HR signals and lakehouse baselines have no Silver source and stay on their queries. The consumer `ueba-observations` compares both ways for the switch's equivalence run; while `legacy` it needs `VIBESOAR_SILVER_SCHEDULE_SHADOW=ueba,identity`, otherwise Gold finds its sources degraded and the run fails. `legacy` is the default and the rollback: nothing changes.

Known limits (accepted, NB-041): Gold lists alerts in the event feed's order; legacy in the alerts query's answer order. They differ only where a product's query lists in another order; factors and scores are unaffected (the decision context sorts alerts by time). While UEBA is on `gold`, Defender's alerts are read by detection's poll and by the scheduled read (the schedule cannot name its reads yet: `NotebookSchedule.reads`, a follow-up before NB-060); the scheduled `events` seals take no intake outcome and count as awaiting one on the Bronze page (with the J2 follow-up on inventory seals); with `VIBESOAR_SILVER_RECORDS_ENABLED` on, `silver-defender-endpoint` v2 stores `endpoint_threats` and `endpoint_machines` whatever the switch.

## Peer groups

Peer groups come from the AD `department` and `office` attributes, for example `finance-zh-zurich` ("Finance ZH, Zurich"). Peer baselines always use the other members of the group, never the user.

## Score (the shipped flow's default parameters = the KNOTS default, weights `ueba-lite-1` in `weights.py`)

The score is the sum of five factors over the last 30 days. A customer changes these in the flow's parameters cell; the KNOTS default keeps them as below, and a test runs the flow and the default on the same contexts (scenario payloads, synthetic inputs, 60 random contexts) and requires identical records. Each factor is capped, and the caps add up to exactly 100.

| Factor | Rule | Points | Cap |
|---|---|---|---|
| Off-hours activity | days with a successful sign-in outside Mon to Fri 07:00 to 19:00 Zurich time, above the peer median (rounded up) | 6 per day | 18 |
| Bulk downloads or staging | days with at least 500 files read and at least 3 × the peer median of files per active day | 8 per day | 24 |
| Unusual sign-in location | successful sign-ins from a city that is neither the user's AD office nor a city a peer signed in from | 10 per city | 20 |
| HR signals (restricted) | active notice period: 16. Role change in the last 90 days: 8 | | 24 |
| Malware on own device | a Defender alert with a threat family or category Malware or Ransomware, not a false positive, on a machine whose only logged-on user is this user | 14 | 14 |

- Failed sign-ins never count, because an attacker's failed attempt is not the user's behaviour.
- Bands: low 0 to 29, medium 30 to 59, high 60 to 100.
- Verdicts: `likely_victim` when the score is low, the own device was hit and no behavioural factor scored. `low_risk` for any other low score. `review` from 30 up. The public verdict ignores the HR factor.

**Demo (SEC-INC-48213), jmeier: 14 of 100, low, likely victim.** Off-hours 0 (none in 30 days). Bulk downloads 0 (none). Unusual location 0 (the only sign-in, from `203.0.113.88`, failed). HR signals 0 (no notice period, no role change). Malware on own device 14 (VaultLeech on LAPTOP-ZH-0412 today). 0 + 0 + 0 + 0 + 14 = 14. Without file activity and HR sources connected the score is still 14, with `complete: false`.

**Scenario (SEC-INC-48198), the departing relationship manager u10227: 78 of 100, high, review.** Off-hours 18 (4 evenings and weekend days after the resignation, peer median 0). Bulk downloads 24 (3 days with 1,800 to 4,212 files read, threshold 500). Unusual location 20 (Konstanz and an unknown place). HR signals 16 (notice period since 10-23, need-to-know HR). Malware 0. Without HR need-to-know the public score is 62, still high. See `capabilities/ueba/scenarios/decide-ueba-user-risk/`.

## Stored on the user entity

- `attributes.ueba` (`UebaScore`, public): `mode`, `source` (`ueba` or the provider id), `score`, `maxScore`, `band`, `verdict`, `peerGroup`, `factors` (`id`, `label`, `status`, `observed`, `evidence`, `points`, `maxPoints`), `restrictedFactors`, `complete`, `windowDays`, `weightsVersion` (`ueba-lite-1` for the KNOTS default, `simple-ueba v<n>` for the flow), `decision`, `computedAt`.
- `decision` (built in, S6): `{"id", "status": "decided" | "fallback", "flowId", "version", "commitSha", "fallbackReason"}`, ids and statuses only. The web shows "Scored by KNOTS Simple UEBA, flow simple-ueba v1" or "Scored by the KNOTS default (KNOTS Simple UEBA): no decision flow in PROD" (`apps/web/src/ueba/`). Overlay scores have none.
- `attributes.uebaHr` (`RestrictedUeba`, restricted): `{"restricted": true, "classification": "confidential", "needToKnow": "hr", "factors": [...], "scoreWithRestricted", "bandWithRestricted", "verdictWithRestricted", "contextSha256", "computedAt"}`. HR data is employee data, not client-identifying data, so the envelope is `confidential` (the user's decision on ADR 0017 C14, 2026-11-04); the need-to-know topic `hr` decides who reads it (a grant, or a team the active access rules name, within the role ceiling and clearance). An envelope stored before that keeps `cid` (the stricter class) until the user is scored again.

Restricted factors appear in the public breakdown only as `{"id": "hr_signals", "status": "restricted", "observed": null, "points": null, ...}`, and the public `score` leaves their points out. Otherwise the total minus the visible factors would reveal them. Every scored user gets an envelope, so having one reveals nothing. Overlay factors that the product marks `restricted: true` are handled the same way.

Writing touches only these two keys. The source is added to `sources` once, and each change emits one `entity.upserted` outbox event (`{"source", "created": false, "aliasesAdded": 0}`, never any values). Each decision emits its own `decision.recorded` event (SM-001: ids, statuses and the flow version, never the context or the record). A result that differs only in `computedAt` is not written again. Users who are not yet in the graph are skipped (`notInGraph`), because identity resolution belongs to the graph. Logs carry counts and connector ids only.

## HR need-to-know (NFR-07)

The rule is implemented in `vibesoar_policy.need_to_know` (`redact`, `redact_attributes`, `may_read`); `restricted.py` re-exports it for the worker. It applies to every reader of entity attributes:

1. A top-level attribute whose value is an object with `"restricted": true` is a restricted envelope.
2. The full envelope is shown only to a subject with a working role (`analyst_l1`, `analyst_l2`, `incident_responder` or `approver`; never `auditor` or `platform_admin`), the grant `need-to-know:<needToKnow>` (here `need-to-know:hr`) and clearance for the envelope's `classification` (`cid`).
3. Everyone else gets `{"restricted": true, "needToKnow": "hr", "masked": true}`.
4. A malformed envelope (no topic, unknown classification) is masked for everyone.

The API's entity routes (`getEntity`, `getEntityNeighbourhood`) apply it before returning entities and audit every unmasked read as `entity.read` (NFR-06). **Open:** the grant `need-to-know:hr` needs a place where grants are stored and approved (see the VS-011 open finding).

## Overlay providers

- `ueba_score` with `{"userId"}` returns one item `{userId, score 0..100, computedAt, peerGroup?, factors: [{id, label, observed?, points, maxPoints?, restricted?}]}` (strict). A score for another user, extra fields or a score above 100 are rejected, and that user keeps their previous score.
- `risky_user` (Entra ID Identity Protection): risk level none 0, low 20, medium 50, high 80. `hidden` is not imported.
- If the provider fails, every remaining user is skipped and the provider is reported as `degraded`. A provider that is not registered, or that answers neither query, raises `OverlayProviderError`.

## Tests

`apps/worker/tests/ueba/` covers the scenario replay with the real mocks (the demo score of 14 and its factor list), each factor rule including its negative cases, peer groups, degraded and invalid sources, overlay import (restricted factors, invalid payloads, outage, Entra), the need-to-know rule for every role, and storage against a throwaway database (other attributes kept, outbox events without values, no rewrite of an unchanged score, no new decision without new activity, users missing from the graph, mode chosen by the step provider, the task).

SM-010 adds `test_decision.py` (the KNOTS default equals the shipped flow on 68 contexts, the catalog and its web texts, need-to-know enforced on a careless record, availability from KNOTS, the context's size bound and hash) and `test_flow_in_prod.py` (with `simple-ueba` in PROD, a database of its own per test: jmeier scored 14 by the flow in the sandbox with its `decision` naming flow, version and commit, the promotion canary passes, a second run asks for nothing; a broken PROD version holds the requests and then falls back to the KNOTS default with reason `run_failed`).
