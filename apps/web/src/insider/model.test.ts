import { schemas } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { insiderError, type RevealRequest } from "./api";
import {
  caseClassifications,
  furtherReasons,
  isJustification,
  isOwningTeam,
  mayDecideLegal,
  mayDecideReveal,
  pendingStepRole,
  readsMasked,
  revealStage,
  subjectChoices,
  suggestedTrigger,
  teamName,
  worksCase,
} from "./model";
import { stubQueryFor } from "./stubs";
import { APPROVED, collection, EXPIRED, HR_APPROVED, reveal } from "./test/fixtures";

const asReveal = (o: Record<string, unknown> = {}): RevealRequest =>
  schemas.RequestSubjectRevealResponse.parse(reveal(o));
const NOW = Date.parse("2026-11-05T10:00:00Z");
const HR = { id: "hbaer", roles: ["hr_case_officer"], groupIds: ["hr-er"] };
const LEGAL = { id: "ylang", roles: ["legal_counsel"], groupIds: ["legal"] };

describe("the reveal's stage", () => {
  it("follows HR, then Legal, then the end", () => {
    expect(revealStage(asReveal(), NOW)).toBe("requested");
    expect(revealStage(asReveal(HR_APPROVED), NOW)).toBe("hr_approved");
    expect(revealStage(asReveal(APPROVED), NOW)).toBe("approved");
    expect(revealStage(asReveal(APPROVED), Date.parse("2026-11-17T09:00:00Z"))).toBe("expired");
    expect(revealStage(asReveal(EXPIRED), NOW)).toBe("expired");
    expect(revealStage(asReveal({ status: "rejected" }), NOW)).toBe("rejected");
  });

  it("waits for HR first, then for Legal", () => {
    expect(pendingStepRole(asReveal())).toBe("hr_case_officer");
    expect(pendingStepRole(asReveal(HR_APPROVED))).toBe("legal_counsel");
    expect(pendingStepRole(asReveal(APPROVED))).toBeUndefined();
  });
});

describe("who is offered a decision (IR5)", () => {
  it("offers the step's role, never the requester, a reader, the opener or the first decider", () => {
    expect(mayDecideReveal(HR, asReveal(), "pfrei")).toBe(true);
    expect(mayDecideReveal(LEGAL, asReveal(), "pfrei")).toBe(false);
    expect(mayDecideReveal(LEGAL, asReveal(HR_APPROVED), "pfrei")).toBe(true);
    expect(mayDecideReveal(HR, asReveal(HR_APPROVED), "pfrei")).toBe(false);
    expect(mayDecideReveal(HR, asReveal(), "hbaer")).toBe(false);
    expect(mayDecideReveal({ ...HR, id: "irt2" }, asReveal(), "pfrei")).toBe(false);
    expect(mayDecideReveal(undefined, asReveal(), "pfrei")).toBe(false);
  });

  it("offers Legal the collection, never its requester", () => {
    const pending = schemas.RequestCollectionResponse.parse(collection());
    expect(mayDecideLegal(LEGAL, pending)).toBe(true);
    expect(mayDecideLegal({ ...LEGAL, id: "pfrei" }, pending)).toBe(false);
    expect(mayDecideLegal(HR, pending)).toBe(false);
  });

  it("knows the owning team by role and team", () => {
    expect(
      isOwningTeam(
        { id: "pfrei", roles: ["analyst_l2"], groupIds: ["insider-risk"] },
        "insider-risk",
      ),
    ).toBe(true);
    expect(
      isOwningTeam({ id: "l1", roles: ["analyst_l1"], groupIds: ["insider-risk"] }, "insider-risk"),
    ).toBe(false);
    expect(
      isOwningTeam({ id: "rk", roles: ["analyst_l2"], groupIds: ["soc-l2"] }, "insider-risk"),
    ).toBe(false);
  });
});

describe("the case's clearance (AN-090, AN-063)", () => {
  const TEAM = { id: "pfrei", roles: ["analyst_l2"], groupIds: ["insider-risk"] };
  const READ = { assignmentGroupId: "insider-risk", masked: false };
  const MASKED = { ...READ, masked: true };

  it("works a case the API answers in clear, never one it flags masked", () => {
    expect(readsMasked(READ)).toBe(false);
    expect(worksCase(TEAM, READ)).toBe(true);
    expect(readsMasked(MASKED)).toBe(true);
    expect(worksCase(TEAM, MASKED)).toBe(false);
    expect(worksCase({ ...TEAM, groupIds: ["soc-l2"] }, READ)).toBe(false);
  });

  it("reads the flag only, never a text", () => {
    const markerAsTextWithoutTheFlag = {
      ...READ,
      descriptionMd: "[CID masked]",
      trigger: { summary: "[CID masked] Readable with the case's clearance only." },
    };
    expect(readsMasked(markerAsTextWithoutTheFlag)).toBe(false);
    expect(worksCase(TEAM, markerAsTextWithoutTheFlag)).toBe(true);
  });
});

describe("opening from an incident", () => {
  it("offers the user entities of the signals only", () => {
    const signals = [
      { sourceId: "dlp-gateway", entityRefs: ["user:u10227", "device:laptop-zh-0322"] },
      { sourceId: "proxy", entityRefs: ["user:u10227", "ip:203.0.113.47", "user:jmeier"] },
    ] as unknown as Parameters<typeof subjectChoices>[0];
    expect(subjectChoices(signals)).toEqual(["user:jmeier", "user:u10227"]);
    expect(suggestedTrigger(signals)).toBe("dlp_incident");
    expect(suggestedTrigger([])).toBe("security_incident");
  });

  it("checks a justification like the contract (20 to 2000, one line)", () => {
    expect(isJustification("too short")).toBe(false);
    expect(isJustification("a".repeat(20))).toBe(true);
    expect(isJustification(`${"a".repeat(20)}\nmore`)).toBe(false);
  });
});

describe("the stub query of a list", () => {
  it("narrows the list's query to insider cases and what a stub carries", () => {
    expect(stubQueryFor({ status: "open", sort: "createdAt", order: "desc" })).toEqual({
      type: ["insider_case"],
      limit: 50,
      status: "open",
      sort: "createdAt",
      order: "desc",
    });
    expect(stubQueryFor({ status: "all", sort: "dueAt" })).toEqual({
      type: ["insider_case"],
      limit: 50,
      status: "all",
    });
    expect(stubQueryFor({ type: ["incident"] })).toBeUndefined();
    expect(stubQueryFor({ type: ["incident", "insider_case"] })).toEqual({
      type: ["insider_case"],
      limit: 50,
    });
    expect(stubQueryFor({ priority: ["high"] })).toBeUndefined();
    expect(stubQueryFor({ q: "SEC" })).toBeUndefined();
  });
});

describe("a refusal's vetted details", () => {
  it("keeps the codes and the floor, never the message or an odd value", () => {
    const error = insiderError(422, {
      code: "validation_failed",
      message: "Demo Employee C",
      details: {
        reason: "subject_not_in_trigger",
        floor: "IRG4",
        reasons: ["subject_not_in_trigger", "legal_entity_not_covered", "Demo Employee C"],
        field: "subjectEntityId",
      },
    });
    expect(error.reason).toBe("subject_not_in_trigger");
    expect(error.floor).toBe("IRG4");
    expect(error.reasons).toEqual(["subject_not_in_trigger", "legal_entity_not_covered"]);
    expect(furtherReasons(error)).toEqual(["legal_entity_not_covered"]);
    expect(error.message).not.toContain("Demo");
    expect(
      insiderError(422, { details: { floor: "<b>", reason: "Not a code" } }).floor,
    ).toBeUndefined();
  });
});

describe("the case's classification (AN-047, IR1)", () => {
  it("is never offered below the trigger's", () => {
    expect(caseClassifications("cid")).toEqual({ options: ["cid"], initial: "cid" });
    expect(caseClassifications("confidential")).toEqual({
      options: ["confidential", "cid"],
      initial: "confidential",
    });
    expect(caseClassifications("internal").initial).toBe("confidential");
  });

  it("asks for it when the browser does not know the trigger's: no default", () => {
    for (const unknown of [undefined, null, "secret"]) {
      expect(caseClassifications(unknown)).toEqual({
        options: ["confidential", "cid"],
        initial: "",
      });
    }
  });
});

describe("a team's name", () => {
  const groups = [{ id: "insider-risk", name: "Insider Risk" }];
  it("is the reference list's name, else the id", () => {
    expect(teamName(groups, "insider-risk")).toBe("Insider Risk");
    expect(teamName(groups, "soc-l2")).toBe("soc-l2");
    expect(teamName(undefined, "insider-risk")).toBe("insider-risk");
    expect(teamName(groups, null)).toBe("");
  });
});
