import { describe, expect, it } from "vitest";

import { refusalCodes } from "./api";
import {
  blockedReason,
  detectionFromTitle,
  draftFromSignal,
  homeTeam,
  mayEnd,
  mayReview,
  mayWithdraw,
  oneLine,
  previewable,
  scopeOf,
  validText,
} from "./scope";

/**
 * The pure rules of the suppression views (FT-030): the floors in code the button refuses,
 * the scope prefilled from a signal, the text rules and who may do what.
 */
const SIGNAL = {
  id: "2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9",
  sourceId: "fortianalyzer",
  externalId: "20261120-prt07",
  kind: "alert" as const,
  severity: "medium" as const,
  title: "tcp_port_scan from 198.51.100.110 (anomaly)",
  observedAt: "2026-11-20T07:07:12Z",
  receivedAt: "2026-11-20T07:07:40Z",
  entityRefs: ["ip:198.51.100.110", "ip:192.0.2.40"],
  ticketId: null,
  disposition: "new" as const,
  classification: "internal" as const,
  testing: false,
};

describe("the floors in code", () => {
  it("refuses high, critical, mails, staff reports, DLP hits and cid", () => {
    expect(blockedReason(SIGNAL)).toBeUndefined();
    expect(blockedReason({ ...SIGNAL, severity: "high" })).toBe("severity_not_suppressible");
    expect(blockedReason({ ...SIGNAL, severity: "critical" })).toBe("severity_not_suppressible");
    expect(blockedReason({ ...SIGNAL, kind: "reported_mail" })).toBe("kind_not_suppressible");
    expect(blockedReason({ ...SIGNAL, sourceId: "dlp-gateway" })).toBe("source_not_suppressible");
    expect(blockedReason({ ...SIGNAL, classification: "cid" })).toBe(
      "classification_not_suppressible",
    );
  });
});

describe("the scope from a signal", () => {
  it("takes the signature as a prefix, else the exact title", () => {
    expect(detectionFromTitle(SIGNAL.title)).toEqual({ mode: "prefix", text: "tcp_port_scan" });
    expect(detectionFromTitle("Privileged account used outside the change window")).toEqual({
      mode: "exact",
      text: "Privileged account used outside the change window",
    });
    expect(detectionFromTitle("MS.SMB.Server.Trans.Peeking from 192.0.2.1").mode).toBe("prefix");
  });

  it("chooses the first entity and builds the closed scope", () => {
    const draft = draftFromSignal(SIGNAL);
    expect(draft.chosen).toEqual(["ip:198.51.100.110"]);
    expect(scopeOf(draft)).toEqual({
      sourceId: "fortianalyzer",
      kinds: ["alert"],
      severities: ["medium"],
      detection: { titlePrefix: "tcp_port_scan" },
      entities: ["ip:198.51.100.110"],
    });
    const shorterThanAPrefixNeeds = "tcp";
    expect(previewable({ ...draft, text: shorterThanAPrefixNeeds })).toBe(false);
    expect(previewable({ ...draft, mode: "exact", text: shorterThanAPrefixNeeds })).toBe(true);
    expect(previewable({ ...draft, days: 91 })).toBe(false);
  });
});

describe("text and roles", () => {
  it("sends one line and counts what is sent", () => {
    expect(oneLine("first line\n\nsecond\tline ")).toBe("first line second line");
    expect(validText("x".repeat(19))).toBe(false);
    expect(validText(`${"x".repeat(10)}\n${"y".repeat(10)}`)).toBe(true);
    expect(validText("x".repeat(501))).toBe(false);
  });

  it("only a SOC lead other than the creator reviews", () => {
    const lead = { id: "kzimmermann", roles: ["soc_lead"] };
    expect(mayReview(lead, "avogel")).toBe(true);
    expect(mayReview(lead, "kzimmermann")).toBe(false);
    expect(mayReview({ id: "rkeller", roles: ["analyst_l2"] }, "avogel")).toBe(false);
    expect(mayEnd({ id: "avogel", roles: ["analyst_l1"] }, "avogel", "active")).toBe(true);
    expect(mayEnd({ id: "rkeller", roles: ["analyst_l2"] }, "avogel", "active")).toBe(false);
    expect(mayEnd(lead, "avogel", "expired")).toBe(false);
    expect(mayWithdraw({ id: "avogel", roles: [] }, "avogel", "requested", null)).toBe(true);
    expect(mayWithdraw({ id: "avogel", roles: [] }, "avogel", "active", null)).toBe(false);
    expect(mayWithdraw({ id: "avogel", roles: [] }, "avogel", "active", 2)).toBe(true);
  });

  it("reads only known refusal codes from an error body", () => {
    expect(
      refusalCodes({ details: { reason: "tier0_scope", reasons: ["tier0_scope", "<b>"] } }),
    ).toEqual(["tier0_scope"]);
    expect(refusalCodes({ details: "x" })).toEqual([]);
    expect(refusalCodes(null)).toEqual([]);
  });
});

describe("the team of a new home (FT-092)", () => {
  const TEAMS = [
    { id: "malware-analysis", capability: "sandbox" },
    { id: "soc-l2", capability: "detection" },
    { id: "insider-risk", capability: "ueba" },
    { id: "soc-leads", capability: "orchestration" },
  ];

  it("is the caller's first detection or UEBA team, never the first team as such", () => {
    expect(homeTeam(["malware-analysis", "soc-l2"], TEAMS)).toBe("soc-l2");
    expect(homeTeam(["soc-leads", "insider-risk"], TEAMS)).toBe("insider-risk");
  });

  it("is none without such a team, or while the teams load", () => {
    expect(homeTeam(["soc-leads", "malware-analysis"], TEAMS)).toBeUndefined();
    expect(homeTeam(["soc-l2"], undefined)).toBeUndefined();
    expect(homeTeam(undefined, TEAMS)).toBeUndefined();
  });
});
