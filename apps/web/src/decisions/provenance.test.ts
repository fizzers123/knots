import { describe, expect, it } from "vitest";

import { appCatalogs, createTranslator } from "../i18n";
import { FALLBACK_REASONS } from "./types";
import {
  platformMessageKey,
  provenanceOf,
  provenanceText,
  visibleScore,
  type Provenance,
} from "./provenance";
import { readDecision, type Decision } from "./types";
import {
  COMMIT,
  decision,
  DECIDED_UEBA,
  DEFAULT_VULN,
  FAILED_DETECTION,
  FAIL_CLOSED_FIREWALL,
  PENDING_SOD,
  UEBA_SCORE,
} from "./test/fixtures";

/**
 * SM-021: who produced a decision, for every status and fallback mode; the defensive
 * reader; the platform finding keys; and the need-to-know rule for scores (NFR-07).
 */
const t = createTranslator(appCatalogs(), "en");

function read(value: unknown): Decision {
  const found = readDecision(value);
  if (found === undefined) throw new Error("not a decision");
  return found;
}

describe("provenanceOf", () => {
  it.each<[string, unknown, Provenance]>([
    ["pending", PENDING_SOD, { kind: "pending" }],
    [
      "decided by a flow",
      DECIDED_UEBA,
      { kind: "flow", ref: { flowId: "simple-ueba", version: 3, commitSha: COMMIT } },
    ],
    ["the KNOTS default", DEFAULT_VULN, { kind: "knots_default", reason: "no_flow" }],
    ["fail closed", FAIL_CLOSED_FIREWALL, { kind: "fail_closed", reason: "run_failed" }],
    ["failed", FAILED_DETECTION, { kind: "failed", reason: "record_rejected" }],
  ])("%s", (_name, value, expected) => {
    expect(provenanceOf(read(value))).toEqual(expected);
  });

  it("treats a fallback of a fail-closed point as fail closed even without the finding", () => {
    const sod = decision("identity_sod", "fallback", {
      fallbackReason: "no_flow",
      assessment: { subject: "ticket:ACC-REQ-48240", verdict: "unknown", riskClass: "high" },
    });
    expect(provenanceOf(read(sod)).kind).toBe("fail_closed");
  });

  it("treats a knots_default point without a default as fail closed (its record says so)", () => {
    const vuln = decision("vulnerability_priority", "fallback", {
      fallbackReason: "no_flow",
      assessment: {
        subject: "ticket:SEC-VUL-48300",
        verdict: "unknown",
        riskClass: "high",
        findings: [
          { kind: "no_decision", severity: "high", messageKey: "decision.fallback.no_flow" },
        ],
      },
    });
    expect(provenanceOf(read(vuln)).kind).toBe("fail_closed");
  });
});

describe("provenanceText", () => {
  it("names the producer, the flow version and the commit (S6)", () => {
    const d = read(DECIDED_UEBA);
    expect(provenanceText(t, d.point, provenanceOf(d))).toBe(
      "Decided by KNOTS Simple UEBA, flow simple-ueba v3 (commit 5a7c9e1)",
    );
  });

  it("names the point's own product, not only the capability", () => {
    const triage = read(
      decision("phishing_triage", "decided", {
        decidedBy: { flowId: "simple-phishing-triage", version: 1, commitSha: COMMIT },
        verdict: {
          subject: "signal:7e9a1c3e-5b7d-4f9a-8c1e-3b5d7f9a1c3e",
          verdict: "clean",
          findings: [],
        },
      }),
    );
    expect(provenanceText(t, triage.point, provenanceOf(triage))).toMatch(
      /^Decided by KNOTS Simple Phishing Triage, flow simple-phishing-triage v1/,
    );
  });

  it.each([
    [
      PENDING_SOD,
      "Pending: KNOTS Simple Identity Governance decides, usually within a few seconds.",
    ],
    [
      DEFAULT_VULN,
      "Decided by the KNOTS default of KNOTS Simple Vulnerability Prioritisation: no decision flow in PROD",
    ],
    [
      FAIL_CLOSED_FIREWALL,
      "Failed closed: cannot be judged and counts as high risk (the decision flow's run failed)",
    ],
    [FAILED_DETECTION, "Not decided: the decision flow's answer was rejected"],
  ])("says what happened", (value, text) => {
    const d = read(value);
    expect(provenanceText(t, d.point, provenanceOf(d))).toBe(text);
  });

  it("has a text for every fallback reason and for an unknown one", () => {
    for (const reason of FALLBACK_REASONS) {
      expect(t(`decisions.reason.${reason}`)).not.toBe(`decisions.reason.${reason}`);
    }
    const d = read(decision("vulnerability_priority", "failed", {}));
    expect(provenanceText(t, d.point, provenanceOf(d))).toBe("Not decided: reason not known");
  });
});

describe("platformMessageKey", () => {
  it("maps every platform finding key decision.fallback.<reason> to a web text", () => {
    for (const reason of FALLBACK_REASONS) {
      const key = platformMessageKey(`decision.fallback.${reason}`);
      expect(key).toBe(`decisions.fallback.${reason}`);
      expect(t(key ?? "")).toMatch(/Counts as high risk\.$/);
    }
    expect(platformMessageKey("decision.fallback.new_reason")).toBe("decisions.fallback.unknown");
    expect(platformMessageKey("firewall.change.overlap")).toBeUndefined();
  });
});

describe("readDecision", () => {
  it("reads a contract decision and keeps its records", () => {
    const d = read(DECIDED_UEBA);
    expect(d.score?.factors.map((f) => [f.name, f.needToKnow])).toEqual([
      ["off_hours_activity", undefined],
      ["bulk_downloads", undefined],
      ["hr_signals", "hr"],
    ]);
  });

  it.each([
    ["not an object", "decided"],
    ["no id", { ...DECIDED_UEBA, id: 7 }],
    ["an unknown point", { ...DECIDED_UEBA, point: "made_up" }],
    ["an unknown status", { ...DECIDED_UEBA, status: "maybe" }],
    ["a subject kind no point decides about", { ...DECIDED_UEBA, subject: "group:admins" }],
    ["decided without a readable version", { ...DECIDED_UEBA, decidedBy: { flowId: "X" } }],
  ])("refuses %s", (_name, value) => {
    expect(readDecision(value)).toBeUndefined();
  });

  it("drops malformed findings and field texts with markup", () => {
    const d = read(
      decision("firewall_change_risk", "decided", {
        decidedBy: { flowId: "simple-firewall-risk", version: 2, commitSha: COMMIT },
        assessment: {
          subject: "ticket:FW-CHG-48231",
          verdict: "review",
          riskClass: "medium",
          findings: [
            {
              kind: "overlap",
              severity: "medium",
              messageKey: "firewall.change.overlap",
              fields: { policyId: 88, note: "<b>x</b>", ok: true },
            },
            { kind: "Bad Kind", severity: "medium", messageKey: "firewall.change.overlap" },
            { kind: "overlap", severity: "huge", messageKey: "firewall.change.overlap" },
          ],
        },
      }),
    );
    expect(d.assessment?.findings).toEqual([
      {
        kind: "overlap",
        severity: "medium",
        messageKey: "firewall.change.overlap",
        fields: { policyId: 88, ok: true },
      },
    ]);
  });

  it("keeps a factor restricted when its need-to-know topic cannot be read", () => {
    const d = read(
      decision("ueba_user_risk", "decided", {
        decidedBy: { flowId: "simple-ueba", version: 3, commitSha: COMMIT },
        score: {
          ...UEBA_SCORE,
          factors: [{ name: "hr_signals", weight: 70, value: 1, points: 70, needToKnow: "H R!" }],
        },
      }),
    );
    expect(d.score?.factors[0]?.needToKnow).toBe("restricted");
    expect(visibleScore(d.score ?? { subject: "", score: 0, factors: [] }, ["hr"]).score).toBe(0);
  });
});

describe("visibleScore (UEBA HR need-to-know, NFR-07)", () => {
  const score = read(DECIDED_UEBA).score;
  if (score == null) throw new Error("no score");

  it("drops restricted factors and subtracts their points by default", () => {
    const visible = visibleScore(score);
    expect(visible.score).toBe(40);
    expect(visible.factors.map((f) => f.name)).toEqual(["off_hours_activity", "bulk_downloads"]);
    expect(visible.withheld).toBe(1);
  });

  it("keeps them for a reader who holds the topic", () => {
    expect(visibleScore(score, ["hr"])).toMatchObject({ score: 70, withheld: 0 });
  });
});
