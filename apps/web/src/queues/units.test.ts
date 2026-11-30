import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { Priority, schemas, TicketType } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import {
  COLUMN_IDS,
  COLUMN_SORT,
  columnOfSort,
  DEFAULT_COLUMNS,
  defaultColumns,
  OPTIONAL_COLUMNS,
  visibleColumns,
} from "./columns";
import { messages } from "./messages";
import { canAssignToMe, canDecide, isPartyTo, REQUEST_TYPES } from "./permissions";
import { isQueueId } from "./queries";
import { applyQuickView, isQuickViewActive, QUICK_VIEWS } from "./QuickViews";
import {
  clearFilters,
  hasFilters,
  parseListSearch,
  queueViewSearch,
  toQueryParams,
  toUrlSearch,
  validateQueueSearch,
} from "./search";
import { AT_RISK_MINUTES, summariseSla, type SlaClock } from "./sla";
import { defaultPrefs, parsePrefs } from "./viewPrefs";
import { nextSort } from "./WorkItemTable";
import { ANALYST, APPROVER, AUDITOR, FIREWALL_REQUEST, INCIDENT, ticket } from "./test/fixtures";

/** Read from disk: Vitest replaces imported CSS (even ?raw) with an empty string. */
const css = readFileSync(resolve(import.meta.dirname, "QueuePage.module.css"), "utf8");
/**
 * The kit's DataTable (RD-020): full width, in a box that scrolls sideways so the last column
 * is never cut off, and one card per row with `stack`.
 */
const kitTableCss = readFileSync(
  resolve(import.meta.dirname, "../ui/DataTable.module.css"),
  "utf8",
);

const NOW = Date.parse("2026-10-27T08:00:00Z");
const at = (minutes: number) => new Date(NOW + minutes * 60_000).toISOString();

describe("summariseSla", () => {
  it("is none without clocks", () => {
    expect(summariseSla([], NOW)).toEqual({ status: "none" });
    expect(summariseSla(undefined, NOW)).toEqual({ status: "none" });
  });

  it("is breached when the API says so, when overdue, or when met late", () => {
    const flagged: SlaClock = { name: "a", dueAt: at(120), breached: true };
    const overdue: SlaClock = { name: "b", dueAt: at(-1), metAt: null, breached: false };
    const late: SlaClock = { name: "c", dueAt: at(-30), metAt: at(-10), breached: false };
    for (const clock of [flagged, overdue, late]) {
      expect(summariseSla([clock], NOW).status).toBe("breached");
    }
    const open: SlaClock = { name: "d", dueAt: at(5), breached: false };
    const earliestBreachedWinsOverOpen = summariseSla([open, flagged, overdue], NOW);
    expect(earliestBreachedWinsOverOpen.clock?.name).toBe("b");
  });

  it("is at risk within the threshold and on track beyond it", () => {
    const soon: SlaClock = { name: "soon", dueAt: at(AT_RISK_MINUTES), breached: false };
    const later: SlaClock = { name: "later", dueAt: at(AT_RISK_MINUTES + 1), breached: false };
    expect(summariseSla([soon], NOW)).toMatchObject({ status: "at_risk", minutesLeft: 60 });
    expect(summariseSla([later], NOW)).toMatchObject({ status: "on_track", minutesLeft: 61 });
    const earliestOpenClockDecides = summariseSla([later, soon], NOW);
    expect(earliestOpenClockDecides.clock?.name).toBe("soon");
  });

  it("is met when every clock was met in time", () => {
    const met: SlaClock = { name: "a", dueAt: at(-10), metAt: at(-20), breached: false };
    expect(summariseSla([met], NOW)).toEqual({ status: "met" });
  });
});

describe("canDecide (four-eyes, NFR-05)", () => {
  it("offers approve and reject to an approver on someone else's waiting request", () => {
    expect(canDecide(FIREWALL_REQUEST, APPROVER)).toBe(true);
  });

  it("never offers a decision on the user's own request", () => {
    const asRequester = { ...FIREWALL_REQUEST, requesterId: APPROVER.id, createdBy: "rhuber" };
    const asCreator = { ...FIREWALL_REQUEST, requesterId: "rhuber", createdBy: APPROVER.id };
    const unknownRequester = { ...FIREWALL_REQUEST, requesterId: null };
    for (const own of [asRequester, asCreator, unknownRequester]) {
      expect(isPartyTo(own, APPROVER.id)).toBe(true);
      expect(canDecide(own, APPROVER)).toBe(false);
    }
  });

  it("is denied without a session, without the approver role, for other types and states", () => {
    expect(canDecide(FIREWALL_REQUEST, undefined)).toBe(false);
    expect(canDecide(FIREWALL_REQUEST, ANALYST)).toBe(false);
    expect(canDecide(FIREWALL_REQUEST, AUDITOR)).toBe(false);
    expect(canDecide({ ...FIREWALL_REQUEST, state: "open" }, APPROVER)).toBe(false);
    expect(canDecide({ ...FIREWALL_REQUEST, state: "approved" }, APPROVER)).toBe(false);
    const incident = { ...INCIDENT, requesterId: "rhuber" };
    expect(canDecide(incident, APPROVER)).toBe(false);
  });

  it("offers a line manager (employee) the routed step only in Waiting for my approval", () => {
    const manager = { ...APPROVER, id: "droth", roles: ["employee" as const] };
    const request = { ...FIREWALL_REQUEST, type: "access_request" as const, requesterId: "jmeier" };
    const inWaitingForMyApproval = true;
    expect(canDecide(request, manager, inWaitingForMyApproval)).toBe(true);
    const inInvolvingMeOrRequestedByMe = canDecide(request, manager);
    expect(inInvolvingMeOrRequestedByMe).toBe(false);
    const ownRequest = { ...request, requesterId: "droth" };
    const noLongerWaiting = { ...request, state: "approved" };
    expect(canDecide(ownRequest, manager, inWaitingForMyApproval)).toBe(false);
    expect(canDecide(noLongerWaiting, manager, inWaitingForMyApproval)).toBe(false);
    expect(canDecide(request, ANALYST, inWaitingForMyApproval)).toBe(false);
    expect(canDecide(request, AUDITOR, inWaitingForMyApproval)).toBe(false);
  });

  it("offers a decision on a security exception while it is assessed", () => {
    const exception = { ...FIREWALL_REQUEST, type: "security_exception" as const };
    expect(canDecide({ ...exception, state: "assessing" }, APPROVER)).toBe(true);
    expect(canDecide({ ...exception, state: "waiting_for_approval" }, APPROVER)).toBe(false);
    expect(canDecide({ ...exception, state: "requested" }, APPROVER)).toBe(false);
    const own = { ...exception, state: "assessing", requesterId: APPROVER.id };
    expect(canDecide(own, APPROVER)).toBe(false);
  });

  it("treats exactly the FW-*, ACC-* and SVC-REQ types as requests", () => {
    const prefix: Record<TicketType, string> = {
      incident: "SEC",
      threat_hunt: "SEC",
      problem: "SEC",
      vulnerability: "SEC",
      firewall_change: "FW",
      firewall_request: "FW",
      rule_recertification: "FW",
      access_request: "ACC",
      joiner: "ACC",
      mover: "ACC",
      leaver: "ACC",
      access_review: "ACC",
      service_request: "SVC",
      data_breach: "SEC",
      insider_case: "SEC",
      security_report: "SEC",
      threat_advisory: "SEC",
      finding: "SEC",
      security_exception: "SEC",
    };
    for (const type of Object.values(TicketType)) {
      expect(REQUEST_TYPES.has(type), type).toBe(prefix[type] !== "SEC");
    }
  });
});

describe("canAssignToMe", () => {
  const unassigned = ticket({ id: "SEC-INC-1001", type: "incident", state: "new" });

  it("is offered to a worker of the ticket's group when someone else or nobody has it", () => {
    expect(canAssignToMe(unassigned, ANALYST)).toBe(true);
    expect(canAssignToMe({ ...unassigned, assigneeId: "avogel" }, ANALYST)).toBe(true);
  });

  it("is not offered when already assigned, outside the group, read only or closed", () => {
    expect(canAssignToMe(unassigned, undefined)).toBe(false);
    expect(canAssignToMe({ ...unassigned, assigneeId: ANALYST.id }, ANALYST)).toBe(false);
    expect(canAssignToMe({ ...unassigned, assignmentGroupId: "fw-ops" }, ANALYST)).toBe(false);
    expect(canAssignToMe(unassigned, AUDITOR)).toBe(false);
    expect(canAssignToMe(unassigned, APPROVER)).toBe(false);
    const task = ticket({ id: "SEC-VUL-1002", type: "vulnerability", state: "closed" });
    expect(canAssignToMe(task, ANALYST)).toBe(false);
  });
});

describe("queue ids", () => {
  it("accepts contract slugs only", () => {
    expect(isQueueId("soc-l2")).toBe(true);
    expect(isQueueId("assigned_to_me")).toBe(true);
    for (const bad of ["", "S", "SOC-L2", "../me", "a b", "x".repeat(80)]) {
      expect(isQueueId(bad), bad).toBe(false);
    }
  });
});

describe("messages", () => {
  const en: Record<string, string> = messages.en;

  it("label every ticket type, priority and workflow state", () => {
    const states = [
      ...["new", "in_progress", "contained", "eradication", "recovery", "resolved"],
      ...["open", "waiting_for_approval", "approved", "rejected", "implemented", "closed"],
    ];
    const keys = [
      ...Object.values(TicketType).map((type) => `queues.type.${type}`),
      ...Object.values(Priority).map((priority) => `queues.priority.${priority}`),
      ...states.map((state) => `queues.state.${state}`),
    ];
    for (const key of keys) expect(en[key], key).toBeTypeOf("string");
  });
});

describe("layout CSS (1280px and 400px)", () => {
  it("turns rows into cards below 48rem and keeps the table above", () => {
    const narrow = css.slice(css.indexOf("@media (max-width: 47.99rem)"));
    expect(narrow).not.toBe(css);
    expect(narrow).toMatch(/\.row \{\s*display: grid;/);
    expect(narrow).toMatch(/\.head \{[^}]*clip-path: inset\(50%\)/);
    expect(narrow).toContain("content: attr(data-label)");
    expect(kitTableCss).toMatch(/\.table \{\s*width: 100%;/);
    expect(kitTableCss).toMatch(/\.scroll \{[^}]*overflow-x: auto;/);
    expect(kitTableCss).toMatch(/\[data-stack="true"\] > \.table tr \{\s*display: grid;/);
  });

  it("has no fixed widths that overflow a 400px screen", () => {
    for (const match of css.matchAll(/(?:^|[^-])(?:min-)?width:\s*([\d.]+)(rem|px)/g)) {
      const px = Number(match[1]) * (match[2] === "rem" ? 16 : 1);
      expect(px, match[0]).toBeLessThanOrEqual(400);
    }
    expect(css).toContain("overflow-wrap: anywhere");
  });

  it("gives the title room: at least 18rem, word breaks only, at most two lines", () => {
    const titleCell = /\.titleCell \{([^}]*)\}/.exec(css)?.[1] ?? "";
    expect(titleCell).toContain("min-width: 18rem");
    const breaksTitlesAfterEveryLetterInANarrowColumn = "anywhere";
    expect(titleCell).not.toContain(breaksTitlesAfterEveryLetterInANarrowColumn);
    const titleText = /\.titleText \{([^}]*)\}/.exec(css)?.[1] ?? "";
    expect(titleText).toContain("-webkit-line-clamp: 2");
    const onACard = css.slice(css.indexOf("@media (max-width: 47.99rem)"));
    expect(onACard).toMatch(/\.titleCell \{\s*min-width: 0;/);
  });
});

describe("list view in the URL (search.ts)", () => {
  it("reads lists from commas or arrays, checks every value and removes duplicates", () => {
    const search = parseListSearch({
      type: "incident,bogus,incident",
      state: ["contained", "NOT A STATE"],
      priority: "high, critical",
      classification: "cid",
      sla: "breached,late,breached",
      team: "soc-l2,../etc",
      assignee: "rkeller",
      q: "  Finance ",
      status: "closed",
      sort: "dueAt",
      order: "asc",
    });
    expect(search).toEqual({
      type: ["incident"],
      state: ["contained"],
      priority: ["high", "critical"],
      classification: ["cid"],
      sla: ["breached"],
      team: ["soc-l2"],
      tag: [],
      excludeTag: [],
      includeTesting: false,
      assignee: "rkeller",
      q: "Finance",
      status: "closed",
      sort: "dueAt",
      order: "asc",
    });
  });

  it("falls back to the API defaults for invalid status, sort, order and short searches", () => {
    expect(
      parseListSearch({
        status: "x",
        sort: "description",
        order: "up",
        q: "a",
        assignee: "Bad Id",
      }),
    ).toEqual({
      type: [],
      state: [],
      priority: [],
      classification: [],
      sla: [],
      team: [],
      tag: [],
      excludeTag: [],
      includeTesting: false,
      status: "open",
    });
    const qAsTheRouterParsesIt = 48213;
    expect(parseListSearch({ q: qAsTheRouterParsesIt }).q).toBe("48213");
    expect(parseListSearch({ type: Array.from({ length: 30 }, () => "incident") }).type).toEqual([
      "incident",
    ]);
  });

  it("writes only what differs from the defaults and round-trips", () => {
    expect(toUrlSearch(parseListSearch({}))).toEqual({});
    const raw = { type: "incident,problem", status: "all", sort: "priority", order: "desc" };
    expect(toUrlSearch(parseListSearch(raw))).toEqual(raw);
    const onlyTheOrderDiffers = { order: "asc" };
    expect(toUrlSearch(parseListSearch(onlyTheOrderDiffers))).toEqual({
      sort: "createdAt",
      order: "asc",
    });
  });

  it("keeps other params such as the entity drawer's", () => {
    expect(validateQueueSearch({ entity: "device:x", type: "bogus", status: "closed" })).toEqual({
      entity: "device:x",
      status: "closed",
    });
  });

  it("builds the API query with team and assignee under their contract names", () => {
    const params = toQueryParams(
      parseListSearch({ team: "soc-l2", assignee: "rkeller", priority: "high" }),
    );
    expect(params).toEqual({
      status: "open",
      sort: "createdAt",
      order: "desc",
      priority: ["high"],
      assignmentGroupId: ["soc-l2"],
      assigneeId: "rkeller",
    });
  });

  it("sends the SLA status filter as slaStatus and counts it as a filter", () => {
    const search = parseListSearch({ sla: "at_risk,breached", sort: "slaDueAt", order: "asc" });
    expect(hasFilters(search)).toBe(true);
    expect(toQueryParams(search)).toEqual({
      status: "open",
      sort: "slaDueAt",
      order: "asc",
      slaStatus: ["at_risk", "breached"],
    });
    expect(toUrlSearch(search)).toEqual({
      sla: "at_risk,breached",
      sort: "slaDueAt",
      order: "asc",
    });
    expect(queueViewSearch({ sla: ["breached"], sort: "slaDueAt", order: "asc" })).toEqual({
      sla: "breached",
      sort: "slaDueAt",
      order: "asc",
    });
  });

  it("reads the tag filters and the test items switch: `testing` only with the switch on, never in none of, a tag in both is any of (LV-021)", () => {
    const search = parseListSearch({
      tag: "third-party,testing,BAD TAG",
      excludeTag: "insider,third-party,testing",
    });
    expect(search.tag).toEqual(["third-party"]);
    expect(search.excludeTag).toEqual(["insider"]);
    expect(search.includeTesting).toBe(false);
    expect(hasFilters(search)).toBe(true);
    expect(toQueryParams(search)).toEqual({
      status: "open",
      sort: "createdAt",
      order: "desc",
      tag: ["third-party"],
      excludeTag: ["insider"],
    });
    expect(toUrlSearch(search)).toEqual({ tag: "third-party", excludeTag: "insider" });

    const shown = parseListSearch({ testing: "show", tag: "testing" });
    expect(shown.includeTesting).toBe(true);
    expect(shown.tag).toEqual(["testing"]);
    expect(toQueryParams(shown)).toMatchObject({ includeTesting: true, tag: ["testing"] });
    expect(toUrlSearch(shown)).toEqual({ tag: "testing", testing: "show" });
    const anythingButShow = parseListSearch({ testing: "yes" });
    expect(anythingButShow.includeTesting).toBe(false);
    expect(toQueryParams(parseListSearch({}))).not.toHaveProperty("includeTesting");
    const clearedKeepsTheViewSetting = clearFilters(shown);
    expect(clearedKeepsTheViewSetting.includeTesting).toBe(true);
    expect(clearedKeepsTheViewSetting.tag).toEqual([]);
  });

  it("clears filters but keeps status and sort", () => {
    const search = parseListSearch({ type: "incident", q: "abc", status: "all", sort: "id" });
    expect(clearFilters(search)).toEqual({
      type: [],
      state: [],
      priority: [],
      classification: [],
      sla: [],
      team: [],
      tag: [],
      excludeTag: [],
      includeTesting: false,
      status: "all",
      sort: "id",
    });
  });
});

describe("columns and sort", () => {
  it("always shows ID and title first and keeps the table order", () => {
    expect(visibleColumns([])).toEqual(["id", "title"]);
    expect(visibleColumns(["due", "type"])).toEqual(["id", "title", "type", "due"]);
  });

  it("always shows the column the list is sorted by", () => {
    expect(visibleColumns(["type"], "dueAt")).toEqual(["id", "title", "type", "due"]);
    expect(visibleColumns([], "slaDueAt")).toEqual(["id", "title", "sla"]);
    expect(visibleColumns(["due"], "dueAt")).toEqual(["id", "title", "due"]);
    expect(columnOfSort("slaDueAt")).toBe("sla");
  });

  it("leaves Updated and Due out by default below 1440px, but still offers them", () => {
    expect(defaultColumns(true)).toEqual([...DEFAULT_COLUMNS]);
    expect(defaultColumns(false)).toEqual([
      "type",
      "state",
      "priority",
      "team",
      "assignee",
      "sla",
      "tags",
    ]);
    expect(defaultPrefs(false).columns).not.toContain("due");
    expect(defaultPrefs(true).columns).toContain("updated");
    expect(OPTIONAL_COLUMNS).toContain("due");
    expect(OPTIONAL_COLUMNS).toContain("updated");
  });

  it("sorts only by keys the API supports", () => {
    expect(Object.keys(COLUMN_SORT).sort()).toEqual(
      [
        "assignee",
        "created",
        "due",
        "id",
        "priority",
        "sla",
        "state",
        "team",
        "title",
        "type",
        "updated",
      ].sort(),
    );
    const classificationWithoutAnApiSort = COLUMN_SORT.classification;
    const slaByTheNextOpenDeadline = COLUMN_SORT.sla;
    expect(classificationWithoutAnApiSort).toBeUndefined();
    expect(slaByTheNextOpenDeadline).toBe("slaDueAt");
    expect(nextSort("slaDueAt", { sort: "createdAt", order: "desc" })).toEqual({
      sort: "slaDueAt",
      order: "asc",
    });
  });

  it("toggles the active column and starts others in their natural order", () => {
    const current = { sort: "createdAt", order: "desc" } as const;
    expect(nextSort("createdAt", current)).toEqual({ sort: "createdAt", order: "asc" });
    expect(nextSort("dueAt", current)).toEqual({ sort: "dueAt", order: "asc" });
    expect(nextSort("priority", current)).toEqual({ sort: "priority", order: "desc" });
    expect(nextSort("id", current)).toEqual({ sort: "id", order: "asc" });
    expect(nextSort("title", current)).toEqual({ sort: "title", order: "asc" });
    expect(nextSort("assigneeId", current)).toEqual({ sort: "assigneeId", order: "asc" });
  });

  it("has a catalog label for every column", () => {
    const en: Record<string, string> = messages.en;
    for (const column of COLUMN_IDS)
      expect(en[`queues.column.${column}`], column).toBeTypeOf("string");
  });
});

describe("view settings (viewPrefs.ts)", () => {
  it("reads stored settings and drops unknown or fixed columns", () => {
    expect(
      parsePrefs(JSON.stringify({ columns: ["due", "id", "nope", "due"], density: "compact" })),
    ).toEqual({ columns: ["due"], density: "compact" });
  });

  it("gives the defaults for missing or malformed values", () => {
    for (const raw of [null, "", "{", "42", "null", JSON.stringify({ density: "huge" })]) {
      expect(parsePrefs(raw), String(raw)).toEqual(defaultPrefs());
    }
  });
});

describe("quick views (QuickViews.tsx)", () => {
  it("sets the preset's filters and sort, keeps Open / Closed / All and drops other filters", () => {
    const high = QUICK_VIEWS.find((view) => view.id === "high-incidents");
    if (high === undefined) throw new Error("no high-incidents preset");
    const current = parseListSearch({ status: "all", q: "Finance", team: "soc-l2" });
    const next = applyQuickView(current, high.view);
    expect(toUrlSearch(next)).toEqual({
      type: "incident",
      priority: "high,critical",
      status: "all",
      sort: "slaDueAt",
      order: "asc",
    });
    expect(isQuickViewActive(next, high.view)).toBe(true);
    expect(isQuickViewActive(current, high.view)).toBe(false);
  });

  it("only uses filters the API has (no client-side filtering)", () => {
    for (const { view } of QUICK_VIEWS) {
      const params = toQueryParams(applyQuickView(parseListSearch({}), view));
      expect(schemas.ListQueueTicketsQueryParams.safeParse(params).success).toBe(true);
    }
  });
});
