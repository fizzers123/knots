# Signals and source statistics (`vibesoar_api.signals`, KN-013)

## Routes (from `vibesoar_contracts.routes`)

| Operation | Route | Who |
|---|---|---|
| `listSignals` | `GET /signals` | roles with `signal.read`: analysts and incident responders in a `detection` or `ueba` team and SOC leads (linked and unlinked), everyone else with the rule (approvers, auditors, analysts of other teams) linked only. 60 requests per user and minute. Filters `sourceId`, `kind`, `severity`, `disposition`, `ticketId`, `suppressionId` (the SOC suppression that matched it, FT-030), `receivedFrom`/`receivedTo`; newest first, cursor pagination, `limit` up to 200 |
| `getSignal` | `GET /signals/{signalId}` | as above; anything not readable is 404. 300 requests per user and minute |
| `getSourceStats` | `GET /sources/stats?bucket=hour\|day&sourceId=` | `platform_admin` and `soc_lead` (`source_stats.read`); counts only |

`platform_admin` and `employee` have no `signal.read` rule and get 403 on the signal routes.

A signal carries `suppressionId` when a SOC suppression matched it (ADR 0025 S4): a `suppressed` signal it hid, or a `correlated` one it lowered or that joined an open case.

## Reading signals (`service.py`)

1. No `signal.read` rule: 403.
2. `vibesoar.unlinked_signals` is set for the transaction **every time**: `on` only if `vibesoar_policy.may_read_unlinked_signals(principal, group_capabilities)` (the capabilities of the caller's groups are read from `assignment_groups`), else empty. A value set on the connection beforehand is overwritten, so setting the flag yourself reveals nothing; no request parameter can set it (unknown query parameters answer 422).
3. Row level security hides signals above the caller's clearance and linked signals whose ticket the caller cannot see.
4. Each row passes `can(signal.read)` with its ticket's attributes (`signal_resource`): a linked signal is read by whoever reads its ticket (capped by the higher of both classifications), an unlinked one only with triage rights. Lists and `getSignal` agree.
5. A list request scans at most 2,000 rows and then answers with a cursor.
6. Every `cid` signal returned, and every `confidential` one of the DLP gateway, gets a `signal.read` audit record (`SensitiveResource.SIGNAL`: the signal id, its source, ticket and classification, never its content), committed before the response.

## Source statistics (`stats.py`)

`signal_stats()` is a `SECURITY DEFINER` function (migration 0011) that returns counts per source and bucket, median lag and the last receipt, never a row. Windows are fixed: 24 hourly buckets ending with the current hour or 30 daily buckets ending today. Every bucket is listed, zeros included.

- `received` = stored signals + duplicates; `suppressed` = suppressed + duplicates (counted, never stored twice); `duplicates` on their own (per source and bucket); `errors` = items rejected at the boundary; `errorRate` = errors / (received + errors).
- `lagSeconds`: median lag of the latest bucket with signals. `lastReceivedAt` is rounded down to the bucket.
- Sensitive sources (`portal`, `report-phishing`, `dlp-gateway`): counts from 1 to 4 are shown as 0, per bucket and in total, so the statistics never point at one person's report or DLP hit. Health uses the exact figures.
- `state` from the last 24 hours: `down` if only errors arrived in the last 3 hours, or a continuous source has been silent for 10 times its usual gap (at least 30 minutes, or nothing for 24 hours); `degraded` at 5 % errors over the last 3 hours or a lag of 15 minutes; else `ok`. The portal and the Defender for Endpoint alert path are not continuous.
- Sources listed: the configured ones (`sources.configure`, default the demo catalog) and any that has data.

## Hand-over for the staff portal (`intake.py`, used by KN-015)

```python
from vibesoar_api.signals import PortalReportSignal, ReportedMailSignal, queue_portal_report, queue_reported_mail

await queue_portal_report(session, ticket_id="SEC-RPT-…", report=PortalReportSignal(
    report_id=…, submitted_at=…, submitted_by="jmeier", category="phishing", device_name=None))
await queue_reported_mail(session, ticket_id="SEC-RPT-…", mail=ReportedMailSignal(
    message_id="<…@….example>", reported_by="jmeier@privatbank.example", reported_at=…,
    original_sender="…", original_subject="…", attachment_sha256=[…], verdict_hint="unknown"))
```

Call it in the transaction that creates the work item. A reported mail's job id is a hash of Message-ID, reporter and time reported, so a colleague's report of the same mail is queued too. It queues `vibesoar.signals.ingest_reported` (Procrastinate, queueing lock per report, so a retry queues nothing new); the worker validates the job, runs the source's normaliser and stores the signal linked to the work item (`correlated`). Only catalog values and ids go in, never the employee's free text.

## Tests

`apps/api/tests/signals/`: visibility per role (analyst, responder, auditor, approver, admin, employee), the self-set flag, cid read audit, filters and pagination, stats equal to the stored rows and counters, no business data in the stats, health states, the portal hand-over.
