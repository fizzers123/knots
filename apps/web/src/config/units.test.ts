import { ConfigGateRefusal, Role } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { buildMenu } from "../home/menu";
import {
  configAccess,
  configPlace,
  mayApproveOwner,
  mayAskAccessAsOf,
  mayMarkDegraded,
  mayReadEvidence,
  simulatesCountsOnly,
} from "./access";
import {
  configErrorKey,
  InvalidRequestError,
  KNOWN_REASONS,
  type ConfigDomain,
  type ConfigVersion,
  type DiffLine,
  type PromotionGate,
  type ShadowEvaluation,
} from "./api";
import { ApiError } from "../shell/api";
import {
  hasControlCharacter,
  justificationLength,
  justificationProblem,
  JUSTIFICATION_MAX,
  JUSTIFICATION_MIN,
} from "./justification";
import {
  barSegments,
  blockingChecks,
  emergencyPossible,
  ownStake,
  reviewableShadow,
  rollbackTarget,
  shadowTotals,
  versionSteps,
} from "./lifecycle";
import { classifyDiffLine, diffMatrices, unifiedLines } from "./matrix";
import { parseDomain, parseVersion, validateDiffSearch } from "./paths";
import { messages } from "./messages";
import { domain, DIFF_LINES, gate, shadowEvaluation, version } from "./test/fixtures";

/**
 * Pure parts of the access configuration views: the justification rule, the diff
 * matrices, the shadow bars and review set, the gate's blocking checks, the rollback
 * offer, the access mirror of the pipeline's rules, URL parsing and error keys.
 */
const v = (n: 1 | 2 | 3, fields: Record<string, unknown> = {}) =>
  version(n, fields) as unknown as ConfigVersion;

describe("justification (C7, BD-001)", () => {
  it("takes its bounds from the generated contract", () => {
    expect(JUSTIFICATION_MIN).toBe(20);
    expect(JUSTIFICATION_MAX).toBe(2000);
  });

  it("is checked once trimmed, by code point as the API counts them", () => {
    expect(justificationProblem("")).toBe("tooShort");
    expect(justificationProblem(`   ${"a".repeat(19)}   `)).toBe("tooShort");
    expect(justificationProblem("a".repeat(20))).toBeUndefined();
    expect(justificationProblem(`  ${"a".repeat(2000)}  `)).toBeUndefined();
    expect(justificationProblem("a".repeat(2001))).toBe("tooLong");
    const twentyEmojiIn40Utf16Units = "😀".repeat(20);
    expect(justificationLength(twentyEmojiIn40Utf16Units)).toBe(20);
    expect(justificationProblem("😀".repeat(19))).toBe("tooShort");
  });

  it("refuses control characters: C0, DEL and C1, line breaks included", () => {
    for (const code of [0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x7f, 0x85, 0x9f]) {
      const text = `Twenty characters ok ${String.fromCodePoint(code)} more`;
      expect(hasControlCharacter(text), code.toString(16)).toBe(true);
      expect(justificationProblem(text)).toBe("control");
    }
    expect(hasControlCharacter("Bank change CHG-48290: “Zürich” – ok")).toBe(false);
  });
});

describe("diff matrices", () => {
  const lines = DIFF_LINES as unknown as DiffLine[];

  it("puts action scopes and per-type reads into role rows", () => {
    const m = diffMatrices(lines);
    expect(m.actions.rows).toEqual(["analyst_l1"]);
    expect(m.actions.columns).toEqual(["ticket.comment"]);
    expect(m.actions.cells.get("analyst_l1")?.get("ticket.comment")).toMatchObject({
      before: "involved",
      after: "work",
      direction: "narrower",
    });
    expect(m.typeReads.rows).toEqual(["analyst_l2"]);
    expect(m.typeReads.cells.get("analyst_l2")?.get("firewall_request")?.before).toBeNull();
    expect(m.other).toHaveLength(1);
    expect(m.counts).toEqual({ wider: 2, narrower: 1, both: 0 });
  });

  it("orders roles and ticket types as the contract does", () => {
    const line = (role: string, ticketType: string): DiffLine =>
      ({
        area: "type_read",
        path: `roles.${role}.readByTicketType.${ticketType}`,
        role,
        ticketType,
        before: "work",
        after: "global",
        direction: "wider",
      }) as DiffLine;
    const m = diffMatrices([
      line("soc_lead", "rule_recertification"),
      line("analyst_l1", "firewall_request"),
      line("analyst_l1", "incident"),
    ]);
    expect(m.typeReads.rows).toEqual(["analyst_l1", "soc_lead"]);
    expect(m.typeReads.columns).toEqual(["incident", "firewall_request", "rule_recertification"]);
  });

  it("classifies unified diff lines", () => {
    expect(classifyDiffLine("@@ -1 +1 @@")).toBe("hunk");
    expect(classifyDiffLine("+added")).toBe("add");
    expect(classifyDiffLine("-removed")).toBe("remove");
    expect(classifyDiffLine("+++ b/file")).toBe("context");
    expect(classifyDiffLine("--- a/file")).toBe("context");
    expect(classifyDiffLine(" same")).toBe("context");
    expect(unifiedLines("a\n+b\n")).toEqual([
      { kind: "context", text: "a" },
      { kind: "add", text: "+b" },
    ]);
  });
});

describe("life cycle", () => {
  const evaluation = shadowEvaluation() as unknown as ShadowEvaluation;

  it("totals the shadow counts and lays out the bars on 0–100, a tiny share still visible", () => {
    expect(shadowTotals([evaluation, evaluation])).toEqual({
      same: 3628,
      newlyAllowed: 24,
      newlyDenied: 0,
      decisions: 3652,
    });
    const segments = barSegments(shadowTotals([evaluation]));
    expect(segments.map((s) => s.kind)).toEqual(["same", "newlyAllowed"]);
    expect(segments.reduce((sum, s) => sum + s.width, 0)).toBeCloseTo(100, 6);
    expect(segments[1]?.x).toBeCloseTo(segments[0]?.width ?? 0, 6);
    expect(barSegments({ same: 0, newlyAllowed: 0, newlyDenied: 0, decisions: 0 })).toEqual([]);
    const withATinyShare = barSegments({
      same: 100000,
      newlyAllowed: 0,
      newlyDenied: 1,
      decisions: 100001,
    });
    expect(withATinyShare[1]?.width).toBeGreaterThan(0.4);
  });

  it("reviews only completed evaluations against the current PROD version", () => {
    const running = { ...evaluation, id: "x", status: "running" } as ShadowEvaluation;
    const old = { ...evaluation, id: "y", prodVersion: 3 } as ShadowEvaluation;
    expect(reviewableShadow([evaluation, running, old], 1).map((e) => e.id)).toEqual([
      evaluation.id,
    ]);
    expect(reviewableShadow([evaluation], undefined)).toEqual([]);
  });

  it("blocks on every failed check, except a short shadow when an emergency is possible", () => {
    const refused = gate({
      shadow: "shadow_insufficient",
      four_eyes: "own_commit",
    }) as unknown as PromotionGate;
    expect(blockingChecks(refused, false).map((c) => c.name)).toEqual(["shadow", "four_eyes"]);
    expect(blockingChecks(refused, true).map((c) => c.name)).toEqual(["four_eyes"]);
    expect(emergencyPossible({ wider: false, narrower: true })).toBe(true);
    expect(emergencyPossible({ wider: true, narrower: true })).toBe(false);
    expect(emergencyPossible(undefined)).toBe(false);
  });

  it("offers a rollback only from a degraded PROD version", () => {
    expect(rollbackTarget(domain() as unknown as ConfigDomain)).toBeUndefined();
    expect(
      rollbackTarget(
        domain({
          prod: { domain: "rbac", version: 2, status: "degraded" },
          rollbackVersion: 1,
        }) as unknown as ConfigDomain,
      ),
    ).toEqual({ from: 2, to: 1 });
  });

  it("knows the steps and who has a stake", () => {
    const v2 = v(2);
    expect(versionSteps(v2)).toEqual({
      deploy: false,
      approveOwner: true,
      promote: true,
      markDegraded: false,
    });
    expect(versionSteps(v(3)).deploy).toBe(true);
    expect(versionSteps(v(1)).markDegraded).toBe(true);
    expect(ownStake(v2, "admin1")).toBe("author");
    expect(ownStake(v(2, { authorId: "admin3", contributorIds: [] }), "admin1")).toBe("deployer");
    expect(ownStake(v2, "admin2")).toBeUndefined();
  });
});

describe("access mirror (G17)", () => {
  it("follows the pipeline's rules", () => {
    expect(configAccess(["platform_admin"])).toBe("manage");
    expect(configAccess(["soc_lead"])).toBe("read");
    expect(configAccess(["auditor"])).toBe("read");
    expect(configAccess(["approver"])).toBe("owner");
    expect(configAccess(["analyst_l2", "incident_responder"])).toBe("none");
    expect(configAccess(["employee", "unknown"])).toBe("none");
    expect(mayMarkDegraded(["soc_lead"])).toBe(true);
    expect(mayMarkDegraded(["auditor"])).toBe(false);
    expect(mayApproveOwner(["approver"])).toBe(true);
    expect(mayApproveOwner(["platform_admin"])).toBe(false);
    expect(mayReadEvidence(["auditor"])).toBe(true);
    expect(mayReadEvidence(["soc_lead"])).toBe(false);
    expect(mayAskAccessAsOf(["platform_admin"])).toBe(false);
    expect(mayAskAccessAsOf(["auditor"])).toBe(true);
    expect(simulatesCountsOnly(["platform_admin"])).toBe(true);
    expect(simulatesCountsOnly(["auditor"])).toBe(false);
  });
});

describe("catalog", () => {
  it("explains every gate refusal of the contract and every reason it maps", () => {
    const en: Record<string, string> = messages.en;
    for (const reason of [...Object.values(ConfigGateRefusal), ...KNOWN_REASONS]) {
      expect(en[`config.refusal.${reason}`], reason).toBeDefined();
    }
  });
});

/**
 * The domains after rbac, in the order they came: sla (FT-040), compliance (FT-050),
 * connectors (FT-061), detection (FT-030), response (FT-031, the playbook values), privacy
 * (AN-012, breach handling), insider (AN-021, insider risk cases) and lint (AN-074, the
 * bank's lint rules).
 */
const DOMAINS_AFTER_RBAC = [
  "sla",
  "compliance",
  "connectors",
  "detection",
  "response",
  "privacy",
  "insider",
  "lint",
] as const;

describe("paths and errors", () => {
  it("parses only known domains and plain version numbers", () => {
    expect(parseDomain("rbac")).toBe("rbac");
    for (const known of DOMAINS_AFTER_RBAC) expect(parseDomain(known)).toBe(known);
    expect(parseDomain("RBAC")).toBeUndefined();
    expect(parseVersion("2")).toBe(2);
    expect(parseVersion("02")).toBeUndefined();
    expect(parseVersion("2; drop")).toBeUndefined();
    expect(validateDiffSearch({ against: "prod" })).toEqual({ against: "prod" });
    expect(validateDiffSearch({ against: "3" })).toEqual({ against: "3" });
    expect(validateDiffSearch({ against: "../x" })).toEqual({});
  });

  it("explains errors from the code and reason only", () => {
    expect(configErrorKey(new ApiError("http", 403, "forbidden", "own_commit"))).toBe(
      "config.refusal.own_commit",
    );
    expect(configErrorKey(new ApiError("http", 403, "forbidden", "unknown_reason"))).toBe(
      "config.error.forbidden",
    );
    expect(configErrorKey(new ApiError("invalid_response", 200, undefined))).toBe(
      "config.error.invalidResponse",
    );
    expect(configErrorKey(new InvalidRequestError("x"))).toBe("config.error.invalid");
    expect(configErrorKey(new Error("boom"))).toBe("config.error.failed");
    expect(configErrorKey(new ApiError("http", 429, "rate_limited"))).toBe(
      "config.error.rateLimited",
    );
  });
});

describe("configPlace: the breadcrumb follows the menu (RD-025)", () => {
  const roles = Object.values(Role);
  /** Every combination of the contract's roles, the empty one included. */
  const combinations = Array.from({ length: 2 ** roles.length }, (_, mask) =>
    roles.filter((_, index) => (mask & (1 << index)) !== 0),
  );

  /** Where `buildMenu` lists Access configuration: its section, or none. */
  function menuSection(held: readonly string[]): string | undefined {
    const sections = buildMenu({ roles: held, groupIds: [], queues: [] });
    return sections.find((section) =>
      [...section.links, ...section.groups.flatMap((group) => group.links)].some(
        (link) => link.kind === "page" && link.id === "admin-access-config",
      ),
    )?.id;
  }

  it.each(combinations.map((held) => [held.join("+") || "(none)", held] as const))(
    "%s",
    (_name, held) => {
      const expected = { admin: "platform", compliance: "ownerReview" } as const;
      const section = menuSection(held);
      expect(configPlace(held)).toBe(
        section === "admin" || section === "compliance" ? expected[section] : undefined,
      );
    },
  );

  it("names the demo people's places", () => {
    expect(configPlace(["platform_admin"])).toBe("platform");
    expect(configPlace(["soc_lead", "analyst_l2"])).toBe("platform");
    expect(configPlace(["approver"])).toBe("ownerReview");
    expect(configPlace(["auditor"])).toBe("ownerReview");
    expect(configPlace(["approver", "platform_admin"])).toBe("platform");
    expect(configPlace(["analyst_l1", "unknown-role"])).toBeUndefined();
  });
});
