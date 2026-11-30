export const AT = "2026-10-30T09:00:00Z";
export const COMMIT = "5a7c9e1b3d5f4a7c9e1b3d5f7a9c1e3b5d7f9a1c";
export const UEBA_SUBJECT = "user:canary-ueba-1";

type Json = Record<string, unknown>;

/**
 * Synthetic decisions for the provenance tests (SM-021). Fictional subjects and made-up
 * commits; no record values from any real system.
 */
export function decision(point: string, status: string, extra: Json = {}): Json {
  const shape: Record<string, [string, string, string]> = {
    ueba_user_risk: ["ueba", "score", UEBA_SUBJECT],
    firewall_change_risk: ["firewall_policy", "assess", "ticket:FW-CHG-48231"],
    vulnerability_priority: ["ticketing", "assess", "ticket:SEC-VUL-48300"],
    phishing_triage: ["detection", "triage", "signal:7e9a1c3e-5b7d-4f9a-8c1e-3b5d7f9a1c3e"],
    detection_rules: ["detection", "detect", "signal:7e9a1c3e-5b7d-4f9a-8c1e-3b5d7f9a1c3e"],
    identity_sod: ["identity", "assess", "ticket:ACC-REQ-48240"],
  };
  const [capability, stage, subject] = shape[point] ?? ["ueba", "score", UEBA_SUBJECT];
  return {
    id: "6d0f3c55-6d2e-4b55-9c4f-1b8d1a0e9a11",
    point,
    capability,
    stage,
    subject,
    status,
    requestedAt: AT,
    decidedAt: status === "pending" ? null : AT,
    ...extra,
  };
}

/** A UEBA score of 70 with 30 points from the restricted HR factor. */
export const UEBA_SCORE: Json = {
  subject: UEBA_SUBJECT,
  score: 70,
  verdict: "review",
  factors: [
    { name: "off_hours_activity", weight: 25, value: 6, points: 20, fields: {} },
    { name: "bulk_downloads", weight: 25, value: 3, points: 20, fields: {} },
    { name: "hr_signals", weight: 30, value: 1, points: 30, fields: {}, needToKnow: "hr" },
  ],
};

export const DECIDED_UEBA = decision("ueba_user_risk", "decided", {
  decidedBy: { flowId: "simple-ueba", version: 3, commitSha: COMMIT },
  score: UEBA_SCORE,
});

export const DEFAULT_VULN = decision("vulnerability_priority", "fallback", {
  fallbackReason: "no_flow",
  assessment: {
    subject: "ticket:SEC-VUL-48300",
    verdict: "review",
    riskClass: "high",
    findings: [],
  },
});

export const FAIL_CLOSED_FIREWALL = decision("firewall_change_risk", "fallback", {
  fallbackReason: "run_failed",
  assessment: {
    subject: "ticket:FW-CHG-48231",
    verdict: "unknown",
    riskClass: "high",
    findings: [
      { kind: "no_decision", severity: "high", messageKey: "decision.fallback.run_failed" },
    ],
  },
});

export const FAILED_DETECTION = decision("detection_rules", "failed", {
  fallbackReason: "record_rejected",
});

export const PENDING_SOD = decision("identity_sod", "pending");
