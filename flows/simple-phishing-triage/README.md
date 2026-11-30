# KNOTS Simple Phishing Triage (`simple-phishing-triage`)

The decision flow of KNOTS Simple Phishing Triage ([ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md), SM-014): stage `triage`, decision point `phishing_triage`. For every mail an employee reports it decides a verdict, `malicious`, `suspicious`, `clean` or `unknown`, and explains it with findings. The verdict pre-fills the analyst's triage. **It never acts**: only an automation rule may start the low-risk purge playbook, under the unchanged four-eyes and flow-origin rules.

## What the flow sees

KNOTS builds one item per reported mail (`subject`: `signal:<id>` of the report) from its own data (`vibesoar_worker.signals.phishing_triage`). No subject line, no file name, no URL path, no free text:

| Context field | What it is |
|---|---|
| `authResults` | SPF, DKIM and DMARC as the bank's mail gateway recorded them; absent when the report carries none or a value is not a known result |
| `sender`, `senderReputation` | the sender domain (`domain:…`) and, when the entity graph knows it, its threat intelligence `labels` and `confidence` |
| `urls` | the link domains and their labels |
| `attachments` | the file (`file:<sha256>`), the extension and the `sandboxVerdict` when a sandbox analysed the file |
| `campaign` | `otherReports` and `otherReporters`: other reports of the same Message-ID or attachment in the last 7 days |

One lookup: `knots.lookup_entity(sender)` tells whether KNOTS has ever seen the sender domain.

## How it decides (the shipped defaults)

1. **Fail closed:** without all three authentication results the verdict is `unknown`, whatever else was seen. The analyst decides.
2. Every indicator adds points (`points` in the parameters cell): DMARC failed 20, SPF failed 10, DKIM failed 5, a sender labelled `phishing`, `malware`, `c2`, `stealer` or `credential-phishing` with confidence 50 or more 40, an unknown sender 5, links with such labels 30, a risky attachment type (`zip`, `iso`, `exe`, `html`, …) 15, a sandbox verdict `malicious` 60 or `suspicious` 25, a campaign of 2 or more reports 20.
3. From 60 points `malicious`, from 25 `suspicious`. Below that the mail is `clean` only if DMARC passes; otherwise `suspicious`.

Each indicator becomes a finding: a kind and a message key from the capability's catalog (`phishing.finding.<kind>`) plus a few typed fields. The UI shows the catalog text.

## How to change it

- **Weights, thresholds, lists:** edit the parameters cell (`points`, `malicious_from`, `suspicious_from`, `bad_labels`, `min_confidence`, `risky_extensions`, `campaign_min_reports`). Example: a bank that wants every DMARC failure treated as at least suspicious sets `points["dmarc_failed"]` to 25.
- **Logic:** change the cells `indicators` and `decide`. A new finding kind needs a catalog entry first (`vibesoar_worker/phishing/decision_spec.py` and the web texts in `apps/web/src/phishing/messages.ts`); a flow cannot widen the catalog, and a finding outside it is rejected (the mail then fails closed to `unknown`).
- **Prove it:** `test_flow.py` must reach 100 % (`make flow-test NAME=simple-phishing-triage`), and the scenarios (`make flows-scenarios`) show what the change does. Then the usual life cycle: TEST, shadow run against PROD (the diff names verdict and finding kinds that change), four-eyes promotion and the canary `flow-simple-phishing-triage`.

## Scenarios

| Scenario | Outcome |
|---|---|
| `rechnung-zip-campaign-is-malicious` | the Rechnung ZIP campaign (two reports of `billing@invoices-portal.example`, SPF and DMARC fail, phishing reputation, ZIP, sandbox malicious): both `malicious`, the second also without the sandbox verdict |
| `newsletter-is-clean` | the October newsletter: authentication passes, known sender, no indicator: `clean` |
| `missing-auth-results-is-unknown` | a report without authentication results: `unknown` (fail closed) |

The canary (`apps/worker/src/vibesoar_worker/canary/definitions.yaml`) reports a canary phish from `canary-phish.example` and expects `malicious` from the version in PROD.
