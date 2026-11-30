import type { SecurityReportOutcome } from "@vibesoar/contracts-ts";

export type PhishingVerdictValue = "malicious" | "suspicious" | "clean" | "unknown";
export type FindingSeverity = "low" | "medium" | "high" | "critical";

export interface PhishingFinding {
  kind: string;
  severity: FindingSeverity;
  messageKey: string;
  fields?: Readonly<Record<string, string | number | boolean>>;
}

/**
 * The phishing triage verdict as the triage view shows it (SM-014), and the triage it
 * suggests. The API route that serves it (`getSecurityReportTriage`) is a pending
 * contract change; until then the panel gets no verdict and shows nothing extra.
 *
 * A `Decision` of the decision point `phishing_triage`, reduced to what the view needs.
 */
export interface PhishingTriage {
  status: "pending" | "decided" | "fallback" | "failed";
  verdict?: PhishingVerdictValue | undefined;
  findings: readonly PhishingFinding[];
  decidedBy?: { flowId: string; version: number } | null | undefined;
}

/** The finding kinds of the capability's catalog; others are shown generically. */
export const FINDING_KINDS: ReadonlySet<string> = new Set([
  "auth_failed",
  "auth_passed",
  "auth_results_missing",
  "sender_reputation",
  "sender_unknown",
  "url_reputation",
  "risky_attachment",
  "sandbox_verdict",
  "campaign_match",
  "no_indicator",
]);

export type Suggestion =
  | { kind: "convert" }
  | { kind: "close"; reason: Extract<SecurityReportOutcome, "no_threat"> }
  | null;

/** What the verdict pre-fills: malicious or suspicious convert, clean closes as no
 * threat, unknown (or no verdict yet) suggests nothing. The analyst always decides. */
export function suggestedTriage(triage: PhishingTriage | undefined): Suggestion {
  if (triage === undefined || triage.status === "pending" || triage.status === "failed") {
    return null;
  }
  switch (triage.verdict) {
    case "malicious":
    case "suspicious":
      return { kind: "convert" };
    case "clean":
      return { kind: "close", reason: "no_threat" };
    default:
      return null;
  }
}

/** The i18n key of a finding: its catalog key, `failClosed` for the platform's own
 * fallback finding, else a generic text (never the key itself). */
export function findingKey(finding: PhishingFinding): string {
  if (finding.messageKey.startsWith("decision.fallback.")) return "phishing.finding.failClosed";
  const own = `phishing.finding.${finding.kind}`;
  return FINDING_KINDS.has(finding.kind) && finding.messageKey === own
    ? own
    : "phishing.finding.other";
}

/** Finding fields as message parameters (plain text, flags as words). */
export function findingParams(finding: PhishingFinding): Record<string, string | number> {
  const params: Record<string, string | number> = {};
  for (const [name, value] of Object.entries(finding.fields ?? {})) {
    params[name] = typeof value === "boolean" ? String(value) : value;
  }
  return params;
}
