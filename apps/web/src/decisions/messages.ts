import type { FeatureMessages } from "../i18n";

/**
 * Strings of the shared decision provenance (SM-021, SIMPLE S4 to S6): who decided, the
 * fallback reasons, the platform's own finding texts (`decision.fallback.<reason>`, read
 * through `platformMessageKey`), the decision points and the generic verdicts.
 */
export const messages = {
  en: {
    "decisions.provenance.label": "Decided by",
    "decisions.provenance.pending": "Pending: {name} decides, usually within a few seconds.",
    "decisions.provenance.flow": "Decided by {name}, flow {flowId} v{version} (commit {commit})",
    "decisions.provenance.default": "Decided by the KNOTS default of {name}: {reason}",
    "decisions.provenance.failClosed":
      "Failed closed: cannot be judged and counts as high risk ({reason})",
    "decisions.provenance.failed": "Not decided: {reason}",
    "decisions.provenance.open": "Open flow {flowId} v{version}",

    "decisions.reason.no_flow": "no decision flow in PROD",
    "decisions.reason.ambiguous_flows": "more than one decision flow in PROD, so neither runs",
    "decisions.reason.run_failed": "the decision flow's run failed",
    "decisions.reason.no_record": "the decision flow gave no answer",
    "decisions.reason.record_rejected": "the decision flow's answer was rejected",
    "decisions.reason.skipped": "the decision flow skipped it",
    "decisions.reason.unknown": "reason not known",

    "decisions.fallback.no_flow":
      "Not assessed by a decision flow: no decision flow in PROD. Counts as high risk.",
    "decisions.fallback.ambiguous_flows":
      "Not assessed: more than one decision flow in PROD, so neither runs. Counts as high risk.",
    "decisions.fallback.run_failed":
      "Not assessed: the decision flow's run failed after its retries. Counts as high risk.",
    "decisions.fallback.no_record":
      "Not assessed: the decision flow gave no answer for it. Counts as high risk.",
    "decisions.fallback.record_rejected":
      "Not assessed: the decision flow's answer broke its contract and was rejected. Counts as high risk.",
    "decisions.fallback.skipped":
      "Not assessed: the decision flow skipped it. Counts as high risk.",
    "decisions.fallback.unknown": "Not assessed by a decision flow. Counts as high risk.",

    "decisions.simpleName.ueba_user_risk": "KNOTS Simple UEBA",
    "decisions.simpleName.firewall_change_risk": "KNOTS Simple Firewall Rule Management",
    "decisions.simpleName.firewall_recertification": "KNOTS Simple Firewall Rule Management",
    "decisions.simpleName.identity_sod": "KNOTS Simple Identity Governance",
    "decisions.simpleName.identity_jml": "KNOTS Simple Identity Governance",
    "decisions.simpleName.detection_rules": "KNOTS Simple Detection",
    "decisions.simpleName.phishing_triage": "KNOTS Simple Phishing Triage",
    "decisions.simpleName.vulnerability_priority": "KNOTS Simple Vulnerability Prioritisation",
    "decisions.simpleName.sample_score": "KNOTS Simple sample score",

    "decisions.point.ueba_user_risk": "User risk score",
    "decisions.point.firewall_change_risk": "Risk of a firewall change",
    "decisions.point.firewall_recertification": "Rules due for recertification",
    "decisions.point.identity_sod": "Segregation of duties check of an access request",
    "decisions.point.identity_jml": "Joiner, mover and leaver proposal",
    "decisions.point.detection_rules": "Detection rules over signals",
    "decisions.point.phishing_triage": "Verdict on a reported mail",
    "decisions.point.vulnerability_priority": "Priority and SLA of a vulnerability",
    "decisions.point.sample_score": "Sample score (the template of every KNOTS Simple flow)",

    "decisions.outcome.label": "Outcome",
    "decisions.outcome.verdict": "Verdict",
    "decisions.outcome.risk": "Risk",
    "decisions.outcome.score": "Score",
    "decisions.outcome.scoreValue": "{score} of 100",
    "decisions.outcome.detectionsLabel": "Detections",
    "decisions.outcome.detections.one": "{count} rule fired",
    "decisions.outcome.detections.other": "{count} rules fired",
    "decisions.outcome.withheld.one":
      "1 restricted factor is not shown and not counted (need-to-know).",
    "decisions.outcome.withheld.other":
      "{count} restricted factors are not shown and not counted (need-to-know).",

    "decisions.verdict.acceptable": "Acceptable",
    "decisions.verdict.review": "Review",
    "decisions.verdict.reject": "Reject",
    "decisions.verdict.unknown": "Cannot be judged",
    "decisions.verdict.malicious": "Malicious",
    "decisions.verdict.suspicious": "Suspicious",
    "decisions.verdict.clean": "Clean",
    "decisions.verdict.selected": "Selected",
    "decisions.verdict.not_selected": "Not selected",
    "decisions.verdict.likely_victim": "Likely victim",
    "decisions.verdict.low_risk": "Low risk",
    "decisions.risk.low": "Low",
    "decisions.risk.medium": "Medium",
    "decisions.risk.high": "High",
    "decisions.risk.critical": "Critical",
  },
} satisfies FeatureMessages;
