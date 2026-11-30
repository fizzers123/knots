# KNOTS Simple UEBA (`simple-ueba`)

The decision flow of **KNOTS Simple UEBA**: stage `score`, decision point `ueba_user_risk` ([ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)). It scores each user's insider risk from 0 to 100 against their peer group and explains the score with five factors. The plumbing (collecting the data, peer groups, need-to-know, storing the score on the user, the UI) stays in KNOTS (`apps/worker/src/vibesoar_worker/ueba/`).

## What it decides

| Factor | Rule (default parameters) | Points | Weight (cap) |
|---|---|---|---|
| `off_hours_activity` | days with a successful sign-in outside Mon to Fri 07:00 to 19:00, above the peer group's median (rounded up) | 6 per day | 18 |
| `bulk_downloads` | days with at least 500 files read and at least 3 x the peers' median daily file count | 8 per day | 24 |
| `unusual_sign_in_location` | places that are neither the user's office nor a place a peer signed in from; an unknown place is always unusual | 10 per place | 20 |
| `hr_signals` (need-to-know `hr`) | an active notice period 16, a role change in the last 90 days 8 | | 24 |
| `malware_on_own_device` | a malware alert on the user's own device in the window | 14 | 14 |

- **Score** = the sum of the factors (the weights add up to 100).
- **Verdict**, judged **without** need-to-know factors so that everyone may see it: `review` from 30 points, `likely_victim` when only the own device was hit, else `low_risk`. The verdict including HR goes into the HR factor's field `verdictWithRestricted`.
- A source that is not connected gives its factor 0 points with `messageKey: ueba.factor.unavailable` and `fields.available: false`; the score is then marked incomplete.

KNOTS shows the HR factor and its points only to readers with HR need-to-know, whatever the flow emits. KNOTS also decides the bands shown next to the score (low below 30, medium below 60, high from 60).

## Input and output

KNOTS requests a score for a user when the user's activity changed (or the 30-day window moved on). The item's `context` is already cut to the window:

| Field | What |
|---|---|
| `today`, `windowDays`, `office`, `peerGroup` | the local date, the window, the AD office and peer group |
| `sources` | `signIns`, `fileActivity`, `hr`, `endpoint`: was the source connected |
| `signInDays` | successful sign-ins per local day: `day`, `weekday` (Monday 0), `first`, `last` (`HH:MM`) |
| `signInPlaces` | the user's distinct places (`null`: unknown) |
| `fileActivity` | `{day, filesRead}` per day |
| `hrSignals` | `{kind: notice_period \| role_change, effectiveFrom, effectiveTo?}` |
| `malwareAlerts` | `{day, device, threat?}` on the own device, oldest first |
| `peerSignInDays`, `peerPlaces`, `peerFileReads` | the peers' anonymous baselines (at most 30 peers) |

The flow emits one `knots.emit_score` per user. Factor names and message keys come from the capability's catalog (`ueba.factor.<name>`, `ueba.factor.unavailable`); the flow writes no free text, only typed `fields` (counts, flags, the short place and device names KNOTS gave it).

## How to change it

1. **Weights, points, thresholds, business hours:** edit the cell tagged `parameters` (JSON literals only). For a trading desk that starts at 06:00, set `business_hours = {"start": "06:00", "end": "19:00", "weekdays": [0, 1, 2, 3, 4]}`. Keep the weights at a total of at most 100 (the test checks 100); a factor never adds more than its weight.
2. **The logic:** edit the rule functions below the parameters. A new factor needs a catalog entry first (a KNOTS change: `vibesoar_worker/ueba/decision_spec.py` and the web catalog); until then KNOTS rejects the record and decides with its default.
3. **Prove it:** update `test_flow.py` (every line must run, 100 % coverage: `make flow-test NAME=simple-ueba`) and the scenarios in `scenarios/` (`make flows-scenarios`). Keep at least two scenarios with different outcomes.
4. **Ship it** through the flow life cycle: commit as your KNOTS login, sync, deploy to TEST, scenario runs, a shadow run against PROD (it names what changes: verdicts, score buckets, the factors that score), promotion by another platform admin, the canary (`flow-simple-ueba` in `apps/worker/src/vibesoar_worker/canary/definitions.yaml`).

Without this flow in PROD, or when its run fails, KNOTS scores with its default (the same rules with these default parameters, `vibesoar_worker/ueba/rules.py`) and the score says "Scored by the KNOTS default".

## Scenarios

| Scenario | Story | Expected |
|---|---|---|
| `jmeier-stays-low-likely-victim` | SEC-INC-48213, the context KNOTS builds on the demo morning: the attacker's failed sign-in does not count, malware on LAPTOP-ZH-0412 does | jmeier 14, `likely_victim`; her colleague 0 |
| `departing-rm-export-scores-high` | SEC-INC-48198: a relationship manager in notice period signs in on evenings and the weekend from new places and reads thousands of files on three days | u10227 at least 60 (78), `review`; a colleague 0 |
| `notice-period-alone-stays-low` | a notice period and nothing else | 16, `low_risk` (the verdict ignores HR) |

The payloads were built with KNOTS' own context builder (`vibesoar_worker.ueba.context.build_context`) from the demo mocks and synthetic observations. Fictional people only.
