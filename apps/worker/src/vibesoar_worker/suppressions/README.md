# The suppressions sweep (`vibesoar_worker.suppressions`, FT-030 step 2b, ADR 0025)

The periodic task `vibesoar.suppressions.sweep` (queue `suppressions`, every minute) runs under the worker's configuration snapshot, so the guardrails are the loaded `detection` version's. The matching itself is [`vibesoar_worker.detection.suppressions`](../detection/README.md) (step 2a); the records and routes are [`vibesoar_api.suppressions`](../../../../api/src/vibesoar_api/suppressions/README.md).

| Step | Event (one audit record, one note on the creating ticket, KNOTS as the actor) |
| --- | --- |
| A request not decided within `requestLapseHours` (72) lapses; a renewal that waits that long is dropped | `suppression.lapsed`, `suppression.renewal_lapsed` |
| Expiry at `expiresAt` | `suppression.expired`, with the signals it hid |
| Three days before the expiry, once per expiry | `suppression.expiry_reminder`, notification `suppression_expiry` to the creator |
| A narrowing of the guardrails in force suspends what no longer fits | `suppression.suspended` (`guardrails_changed`, the reason codes) |
| Every ended UTC day with matches: one `suppression_match_days` row (counts per outcome, first and last match, SHA-256 of the sorted match ids) | `suppression.matches_noted`: chains the day's matches into the audit trail |
| More than `volumeReviewPerDay` matches today | `suppression.review_required` (`volume`) |
| `high` and `critical` signals and incidents of the last ten minutes that the detection paths did not see (an incident a person raised to `high`) | `suppression.review_required` (`true_positive`), and `suppression.review_noted` on the incident |

**The review trigger suspends at once (Q3).** `review.review_on_true_positive` is called by `detection.store.create_incident` (an incident at `high` or above, or from a `high` alert) and `detection.store.attach_alert` (a `high` alert joining a case), in the transaction that opens or joins the incident: every active suppression whose matches named one of its entities within `lookbackDays`, whose scope names one, or whose service owns one of its hosts, is `suspended` (`review_required`) before that transaction commits, with one `suppression_reviews` row per incident (so the same incident never triggers it twice, even after a resume). Every matching cache drops it within its maximum age (`VIBESOAR_SUPPRESSIONS_CACHE_SECONDS`, 5 s). Canary items never trigger a review.

**The shadow evaluation** of a `detection` version in TEST (`shadow.evaluate`, one batch of at most 5,000 signals per run, in its own transaction): PROD's and the candidate's standing rules decide every stored signal received since the running window started (two minutes old at least), and the counts go to `config_shadow_evaluations` (`same`; newly visible as `newlyAllowed`; newly suppressed as `newlyDenied`). A window of 24 h and 1000 signals closes `completed` and the next one opens; the promotion gate counts the reviewed completed windows.

**The kill switch.** `VIBESOAR_SUPPRESSIONS_ENABLED=false` makes matching a no-op; `/readyz` lists `suppressions_disabled` (`settings.readiness_warnings`) and `knots_suppressions_enabled` is 0.

Tests: `apps/worker/tests/suppression_sweep/` (`test_pure.py` without a database; `test_sweep.py` against one, proven by the merge queue).
