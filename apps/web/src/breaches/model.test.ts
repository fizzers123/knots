import { describe, expect, it } from "vitest";

import { appCatalogs, createTranslator } from "../i18n";
import { breachError } from "./api";
import {
  correctionProblem,
  countInput,
  delayReasonProblem,
  describeInput,
  isBelowSuggestion,
  kindOf,
  mayDecideBreach,
  mayOpenBreach,
  mayRequestCorrection,
  mayWorkBreach,
  needsDelayReason,
  nextDeadline,
  NO_FILTERS,
  parseCount,
  periodReversed,
  registerParams,
  type SessionUserLike,
} from "./model";
import { refusalDetails, refusalMessage } from "./parts";
import { VOCABULARIES } from "./test/fixtures";

type Obligations = Parameters<typeof nextDeadline>[0];
type Ticket = Parameters<typeof mayWorkBreach>[1];
type Vocab = Parameters<typeof mayOpenBreach>[2];

const t = createTranslator(appCatalogs(), "en", { strict: true });

function user(id: string, roles: string[], groupIds: string[]): SessionUserLike {
  return { id, displayName: id, roles, groupIds } as SessionUserLike;
}

const BREACH = {
  id: "SEC-PDB-48301",
  type: "data_breach",
  assignmentGroupId: "dpo-ch",
  requesterId: "rkeller",
  createdBy: "rkeller",
} as unknown as Ticket;

describe("clocks", () => {
  it("a missing kind is statutory, the default the API leaves out", () => {
    expect(kindOf({})).toBe("statutory");
    expect(kindOf({ kind: "target" })).toBe("target");
  });

  it("the next deadline is the earliest open one of the regimes that may apply", () => {
    const obligations = [
      {
        regimeId: "gdpr-art33",
        assessment: { status: "not_applicable" },
        deadlines: [{ ruleId: "notification", dueAt: "2026-10-28T00:00:00Z", metAt: null }],
      },
      {
        regimeId: "fadp-art24",
        assessment: { status: "applies" },
        deadlines: [
          {
            ruleId: "report",
            dueAt: "2026-10-29T00:00:00Z",
            metAt: "2026-10-28T00:00:00Z",
            kind: "target",
          },
          { ruleId: "subjects", dueAt: "2026-10-31T00:00:00Z", metAt: null, kind: "target" },
          { ruleId: "follow_up", dueAt: null, metAt: null, kind: "target" },
        ],
      },
    ] as unknown as Obligations;
    expect(nextDeadline(obligations)).toEqual({
      regimeId: "fadp-art24",
      ruleId: "subjects",
      dueAt: "2026-10-31T00:00:00Z",
      kind: "target",
    });
  });

  it("only a passed statutory deadline needs the reasons for the delay", () => {
    const due = "2026-10-30T07:42:00Z";
    expect(
      needsDelayReason(
        { ruleId: "n", dueAt: due, metAt: null, kind: "statutory" },
        "2026-10-30T07:43:00Z",
      ),
    ).toBe(true);
    expect(
      needsDelayReason(
        { ruleId: "n", dueAt: due, metAt: null, kind: "statutory" },
        "2026-10-30T07:41:00Z",
      ),
    ).toBe(false);
    expect(
      needsDelayReason(
        { ruleId: "r", dueAt: due, metAt: null, kind: "target" },
        "2026-11-30T00:00:00Z",
      ),
    ).toBe(false);
    expect(
      needsDelayReason(
        { ruleId: "n", dueAt: null, metAt: null, kind: "statutory" },
        "2026-11-30T00:00:00Z",
      ),
    ).toBe(false);
    expect(needsDelayReason(undefined, "2026-11-30T00:00:00Z")).toBe(false);
  });
});

describe("counts", () => {
  it("a number, a range, an estimate, or nothing", () => {
    expect(parseCount({ mode: "number", min: "350", max: "", estimate: true })).toEqual({
      min: 350,
      max: 350,
      estimate: true,
    });
    expect(parseCount({ mode: "range", min: "100", max: "150", estimate: false })).toEqual({
      min: 100,
      max: 150,
      estimate: false,
    });
    expect(parseCount({ mode: "number", min: "", max: "", estimate: true })).toBeNull();
    expect(parseCount({ mode: "range", min: "150", max: "100", estimate: true })).toBe("invalid");
    expect(parseCount({ mode: "number", min: "about 300", max: "", estimate: true })).toBe(
      "invalid",
    );
    expect(countInput({ min: 100, max: 150, estimate: true }).mode).toBe("range");
    expect(countInput({ min: 350, max: 350, estimate: true }).mode).toBe("number");
  });
});

describe("the suggestion", () => {
  it("names the matrix cell and the floors, explained from the configuration", () => {
    const vocab = VOCABULARIES as unknown as Vocab;
    expect(describeInput("matrix_high_medium", vocab)).toEqual({
      kind: "matrix",
      likelihood: "high",
      severity: "medium",
    });
    expect(describeInput("floor_sensitive_or_credentials", vocab)).toMatchObject({
      kind: "floor",
      why: expect.stringContaining("credentials"),
    });
    expect(describeInput("something_else", vocab)).toEqual({ kind: "other", id: "something_else" });
    expect(isBelowSuggestion("risk", "high")).toBe(true);
    expect(isBelowSuggestion("high", "risk")).toBe(false);
  });
});

describe("who may do what (a mirror; the API decides)", () => {
  const assessor = user("dpo-ch-1", ["approver"], ["dpo-ch"]);
  const deputy = user("dpo-ch-2", ["approver"], ["dpo-ch"]);
  const other = user("dpo-eu-1", ["approver"], ["dpo-eu"]);
  const soc = user("rkeller", ["analyst_l2"], ["soc-l2"]);

  it("the controller's DPO team works the breach, nobody else", () => {
    expect(mayWorkBreach(assessor, BREACH)).toBe(true);
    expect(mayWorkBreach(other, BREACH)).toBe(false);
    expect(mayWorkBreach(soc, BREACH)).toBe(false);
  });

  it("four-eyes: never the author, assessor, asker, creator or requester", () => {
    expect(mayDecideBreach(deputy, BREACH, ["dpo-ch-1"])).toBe(true);
    expect(mayDecideBreach(assessor, BREACH, ["dpo-ch-1"])).toBe(false);
    expect(mayDecideBreach(other, BREACH, [])).toBe(false);
    const ownBreach = { ...BREACH, requesterId: "dpo-ch-2", createdBy: "dpo-ch-2" } as Ticket;
    expect(mayDecideBreach(deputy, ownBreach, [])).toBe(false);
  });

  it("the incident's team or a DPO opens a breach, once the controllers are known", () => {
    const incident = {
      id: "SEC-INC-48213",
      type: "incident",
      assignmentGroupId: "soc-l2",
    } as unknown as Ticket;
    const vocab = VOCABULARIES as unknown as Vocab;
    expect(mayOpenBreach(soc, incident, vocab)).toBe(true);
    expect(mayOpenBreach(soc, incident, undefined)).toBe(false);
    expect(mayOpenBreach(deputy, incident, vocab)).toBe(true);
    expect(mayOpenBreach(user("aweber", ["auditor"], []), incident, vocab)).toBe(false);
  });
});

describe("the register's filters (the API's, AN-060)", () => {
  it("become the query of the API, the last day included", () => {
    expect(registerParams(NO_FILTERS)).toEqual({});
    expect(
      registerParams({
        ...NO_FILTERS,
        controllerId: "eu-subsidiary",
        state: "notifying",
        regimeId: "gdpr-art33",
        deadline: "overdue",
        rating: "none",
        reported: "no",
        from: "2026-10-01",
        to: "2026-10-31",
      }),
    ).toEqual({
      controllerId: "eu-subsidiary",
      state: "notifying",
      regimeId: "gdpr-art33",
      deadline: "overdue",
      riskRating: "none",
      reported: false,
      discoveredFrom: "2026-10-01T00:00:00.000Z",
      discoveredTo: "2026-11-01T00:00:00.000Z",
    });
    expect(registerParams({ ...NO_FILTERS, from: "01.10.2026" })).toEqual({});
  });

  it("know a period that runs backwards", () => {
    expect(periodReversed({ ...NO_FILTERS, from: "2026-10-02", to: "2026-10-01" })).toBe(true);
    expect(periodReversed({ ...NO_FILTERS, from: "2026-10-01", to: "2026-10-01" })).toBe(false);
    expect(periodReversed({ ...NO_FILTERS, from: "2026-10-01" })).toBe(false);
  });
});

describe("the correction of awareness (AN-060)", () => {
  const current = "2026-10-27T08:12:00Z";
  const reason = "The processor's first mail came earlier.";

  it("is earlier only, with a reason of 20 characters on one line", () => {
    expect(correctionProblem(current, "2026-10-27T07:42:00.000Z", reason)).toBeNull();
    expect(correctionProblem(current, undefined, reason)).toBe("time");
    expect(correctionProblem(current, current, reason)).toBe("earlier");
    expect(correctionProblem(current, "2026-10-27T09:00:00Z", reason)).toBe("earlier");
    expect(correctionProblem(current, "2026-10-27T07:42:00Z", "Too short.")).toBe("reason");
    expect(correctionProblem(current, "2026-10-27T07:42:00Z", `${reason}\nmore`)).toBe("reason");
  });

  it("is asked by whoever works the breach while it is open", () => {
    const dpo = user("dpo-ch-1", ["approver"], ["dpo-ch"]);
    const open = { assignmentGroupId: "dpo-ch", state: "notifying" } as unknown as Ticket;
    const closed = { ...open, state: "closed" } as unknown as Ticket;
    expect(mayRequestCorrection(dpo, open)).toBe(true);
    expect(mayRequestCorrection(dpo, closed)).toBe(false);
    expect(mayRequestCorrection(user("aweber", ["auditor"], []), open)).toBe(false);
  });
});

describe("refusals", () => {
  it("are explained by their code, never by their message", () => {
    const error = breachError(409, {
      code: "conflict",
      message: "Jana Meier IBAN CH93",
      details: {
        reason: "documentation_incomplete",
        missingParts: ["measures", "<script>", "risk_rating"],
      },
    });
    expect(refusalMessage(error, t)).toBe("The breach documentation is incomplete.");
    expect(refusalDetails(error, t)).toEqual(["Measures", "Risk rating"]);
    const unknown = breachError(409, {
      code: "conflict",
      message: "free text",
      details: { reason: "brand_new_reason" },
    });
    expect(refusalMessage(unknown, t)).toBe("It changed meanwhile. The page was reloaded.");
    const outage = breachError(503, {
      code: "service_unavailable",
      details: { reason: "privacy_config_unavailable" },
    });
    expect(refusalMessage(outage, t)).toMatch(/not available right now/);
  });
});

describe("nextDeadline and a clock that needs no notice (AN-059)", () => {
  it("skips the clock that is not required", () => {
    const obligations = [
      {
        ticketId: "SEC-PDB-48301",
        regimeId: "fadp-art24",
        assessment: { status: "applies", criteriaMet: [], rationale: "Applies." },
        deadlines: [
          {
            ruleId: "subjects",
            dueAt: "2026-10-29T00:00:00Z",
            metAt: null,
            kind: "target",
            notRequired: {
              subjectInformation: "no",
              revision: 1,
              decidedBy: "dpo-ch-2",
              decidedAt: "2026-10-27T10:00:00Z",
            },
          },
          { ruleId: "report", dueAt: "2026-10-31T00:00:00Z", metAt: null, kind: "target" },
        ],
        submissions: [],
      },
    ] as unknown as Obligations;
    expect(nextDeadline(obligations)?.ruleId).toBe("report");
  });
});

describe("the reasons for a delay after a correction (AN-081)", () => {
  it("asks for 20 to 2000 visible characters", () => {
    expect(delayReasonProblem("  Too short.        ")).toBe("short");
    expect(delayReasonProblem("x".repeat(2001))).toBe("long");
    expect(delayReasonProblem("The awareness was corrected after the sending.")).toBeNull();
  });
});
