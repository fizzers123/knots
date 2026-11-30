# Signal sources (`vibesoar_connectors_mock.sources`, KN-013)

Eight simulated sources of Example Privatbank AG. Each is a `MockConnector` that publishes raw items in its product's own shape. Everything is fictional: documentation IP ranges, `.example` domains, logins `u10001` to `u10400` and the demo people.

| Connector id | Product | Weekday volume | Shape |
|---|---|---|---|
| `sentinel` | Microsoft Sentinel | 220 | `SecurityAlert` rows; `Entities`, `Techniques` as JSON strings; 0.8 % re-sent |
| `defender-xdr` | Microsoft Defender XDR | 380 | Graph `alerts_v2` with evidence |
| `defender-office` | Microsoft Defender for Office 365 | 160 | O365 management activity records, UTC without zone |
| `entra-id-protection` | Microsoft Entra ID Protection | 120 | Graph `riskDetection`; 5 % offline detections hours late |
| `fortianalyzer` | FortiAnalyzer | 700 | log records, epoch seconds; traffic logs are events; a collector outage on about one night in eleven |
| `dlp-gateway` | DLP gateway | 140 | incident export, local time with offset, severity 1 to 4, match counts only |
| `report-phishing` | "Report phishing" mailbox | 45 | reported mails with authentication results |
| `portal` | KNOTS staff portal | never generated | fed by KN-015 through the intake |

About 1,800 items on a weekday, a third on a weekend; quiet nights, peaks between 08:00 and 10:00 Zurich time (`rhythm.py`, CET/CEST computed without a time zone database). A small share of items is malformed (missing or wrongly typed fields, truncation), so the intake's rejection path is exercised.

- **The demo's noise (FT-030, ADR 0025 S9):** every hour FortiAnalyzer also reports the printer discovery of the print server `PRT-ZH-01` (`198.51.100.110`) as a `tcp_port_scan` (anomaly, medium), a few minutes past the hour, from a generator of its own, so the hour's other items are unchanged. The SOC suppresses it in the demo.
- `ConnectorEvent.occurredAt` of a source is when the product **published** the item; the product's own observation time is in the payload. `fetch_events(since)` returns items published in `[since, now]`.
- Items are generated per hour from seeded generators: the live stream, the 30-day backfill and the tests see the same items.
- `add_outage(start, end, truncated_ratio=…)`: reads fail while it lasts; what the product saw meanwhile is published at the end (late, a large lag), part of it truncated.
- `publish(kind, payload, at=…, event_id=…)` adds one item by hand (tests, the portal).
- `build_sources(now=…, generate=…, scheduled_outages=…)` builds all eight; register them in a registry of their own (`defender-office` is also the id of the action mock in `MockSuite`).
