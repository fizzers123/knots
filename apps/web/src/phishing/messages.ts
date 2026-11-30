import type { FeatureMessages } from "../i18n";

/**
 * Strings of KNOTS Simple Phishing Triage (SM-014): the verdict on a reported mail and
 * the texts of the capability's finding catalog (`phishing.finding.<kind>`, the message
 * keys the worker's `vibesoar_worker.phishing.decision_spec` allows a flow to use).
 */
export const messages = {
  en: {
    "phishing.verdict.title": "Phishing triage",
    "phishing.verdict.pending": "Assessment pending",
    "phishing.verdict.failed": "No verdict: triage this report yourself.",
    "phishing.verdict.malicious": "Malicious",
    "phishing.verdict.suspicious": "Suspicious",
    "phishing.verdict.clean": "Clean",
    "phishing.verdict.unknown": "Unknown",
    "phishing.verdict.byFlow": "by KNOTS Simple Phishing Triage, flow {flowId} v{version}",
    "phishing.verdict.byDefault":
      "by the KNOTS default: fail closed, so the verdict is unknown and you decide",
    "phishing.verdict.hint":
      "A verdict only pre-fills your triage. It never closes a report or acts by itself.",
    "phishing.suggest.convert": "Suggested: convert into an incident.",
    "phishing.suggest.close": "Suggested: close as no threat.",
    "phishing.suggest.none": "No suggestion: look at the report yourself.",

    "phishing.finding.auth_failed":
      "Sender authentication failed (SPF {spf}, DKIM {dkim}, DMARC {dmarc}).",
    "phishing.finding.auth_passed": "SPF, DKIM and DMARC pass.",
    "phishing.finding.auth_results_missing":
      "The report has no authentication results, so it cannot be judged.",
    "phishing.finding.sender_reputation":
      "Threat intelligence labels the sender domain {label} (confidence {confidence}).",
    "phishing.finding.sender_unknown": "KNOTS has never seen the sender domain.",
    "phishing.finding.url_reputation": "{count} link domain(s) have a bad reputation.",
    "phishing.finding.risky_attachment": "Risky attachment type: .{extension}",
    "phishing.finding.sandbox_verdict": "The sandbox found the attachment {verdict}.",
    "phishing.finding.campaign_match":
      "{reports} reports of the same mail from {reporters} people.",
    "phishing.finding.no_indicator": "No indicator of phishing found.",
    "phishing.finding.other": "A finding KNOTS cannot show in this view.",
    "phishing.finding.failClosed": "No flow decided: KNOTS failed closed.",
  },
} satisfies FeatureMessages;
