// @vitest-environment node -- reads the realm export from disk; the sidebar groups are pure functions
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { buildMenu, type MenuSection } from "../home/menu";
import { allows } from "../home/policy";
import { appCatalogs, createTranslator } from "../i18n";
import {
  ADDED_PAGE_IDS,
  currentEntry,
  groupEntries,
  groupOf,
  groupSidebar,
  PLATFORM_LAYOUT,
  sidebarPageIds,
  TopicContractError,
  type SidebarModel,
} from "./groupSidebar";
import type { Queue } from "./queries";
import { DEMO_PEOPLE, serverQueues, TEAMS, type DemoLogin } from "./test/demoWorld";

/**
 * RD-003 acceptance for the topic sidebar (ADR 0020 U3, U5):
 * - access does not widen: for every role and role combination of the realm, the pages of
 *   the sidebar and New ▾ equal `buildMenu`'s, plus at most Portal › Start and the create
 *   chooser, and the queue entries equal `buildMenu`'s;
 * - each demo user's sidebar is the one of docs/history/redesign/REDESIGN_BACKLOG.md section 2;
 * - the current-page rule, and a team queue without a topic.
 */
const REALM = resolve(import.meta.dirname, "../../../../infra/keycloak/import/vibesoar-realm.json");

interface RealmUser {
  username: string;
  realmRoles?: string[];
  groups?: string[];
}

const REALM_USERS = (JSON.parse(readFileSync(REALM, "utf8")) as { users: RealmUser[] }).users;

const FRAMEWORKS = [{ name: "NIS2 Article 21 cybersecurity risk-management measures" }];

const t = createTranslator(appCatalogs(), "en", { strict: true });

function subsets<T>(items: readonly T[]): T[][] {
  return items.reduce<T[][]>(
    (all, item) => [...all, ...all.map((subset) => [...subset, item])],
    [[]],
  );
}

/** Every role combination a realm login can have active, with that login's teams. */
const COMBINATIONS: { who: string; roles: string[]; groupIds: string[] }[] = REALM_USERS.flatMap(
  (user) =>
    subsets(user.realmRoles ?? []).map((roles) => ({
      who: `${user.username} as ${roles.join("+") || "nothing"}`,
      roles,
      groupIds: (user.groups ?? []).map((path) => path.replace(/^\//, "")),
    })),
);

function menuFor(roles: readonly string[], groupIds: readonly string[]): MenuSection[] {
  return buildMenu({ roles, groupIds, queues: serverQueues(roles, groupIds), approvalsCount: 2 });
}

function sidebarFor(roles: readonly string[], groupIds: readonly string[]): SidebarModel {
  return groupSidebar(menuFor(roles, groupIds), { roles, groupIds, frameworks: FRAMEWORKS });
}

function menuPages(menu: readonly MenuSection[]): string[] {
  return menu.flatMap((section) =>
    [...section.links, ...section.groups.flatMap((group) => group.links)].flatMap((link) =>
      link.kind === "page" ? [link.id] : [],
    ),
  );
}

function menuQueues(menu: readonly MenuSection[]): string[] {
  return menu.flatMap((section) =>
    [...section.links, ...section.groups.flatMap((group) => group.links)].flatMap((link) =>
      link.kind === "queue" ? [link.queue.id] : [],
    ),
  );
}

function sidebarQueues(model: SidebarModel): string[] {
  return model.groups
    .flatMap(groupEntries)
    .flatMap((entry) => (entry.kind === "queue" ? [entry.queue.id] : []));
}

const sorted = (ids: readonly string[]) => [...ids].sort();

describe("access does not widen (ADR 0020 U5)", () => {
  it("covers every login of the realm and their role combinations", () => {
    expect(REALM_USERS.length).toBeGreaterThanOrEqual(13);
    expect(COMBINATIONS.length).toBeGreaterThan(REALM_USERS.length * 2);
  });

  it.each(COMBINATIONS)("keeps the page set of $who", ({ roles, groupIds }) => {
    const menu = menuFor(roles, groupIds);
    const model = sidebarFor(roles, groupIds);
    const pages = sidebarPageIds(model);
    const everyPageInOnePlace = new Set(pages).size;
    expect(everyPageInOnePlace).toBe(pages.length);
    /** Only the two allowed additions, each only for the role that may open the page. */
    const added = pages.filter((id) => !menuPages(menu).includes(id));
    expect(added.every((id) => ADDED_PAGE_IDS.includes(id))).toBe(true);
    expect(added.includes("portal-start")).toBe(allows(roles, "portal.create"));
    expect(added.includes("create-chooser")).toBe(
      allows(roles, "ticket.create") && model.newMenu.length > 0,
    );
    const everythingBuildMenuOffers = sorted(menuPages(menu));
    expect(sorted(pages.filter((id) => !ADDED_PAGE_IDS.includes(id)))).toEqual(
      everythingBuildMenuOffers,
    );
    const queuesOnlyFromGetQueuesThroughBuildMenuEachOnce = sorted(menuQueues(menu));
    expect(sorted(sidebarQueues(model))).toEqual(queuesOnlyFromGetQueuesThroughBuildMenuEachOnce);
  });

  it.each(COMBINATIONS)("says nothing of Create in the sidebar of $who", ({ roles, groupIds }) => {
    const model = sidebarFor(roles, groupIds);
    const inGroups = model.groups.flatMap(groupEntries);
    expect(inGroups.some((entry) => entry.kind === "page" && entry.id.startsWith("create-"))).toBe(
      false,
    );
    expect(model.groups.map((group) => t(group.labelKey))).not.toContain("Create");
    /** New ▾ offers exactly the creatable types, through buildMenu's create section. */
    const create = menuFor(roles, groupIds).find((section) => section.id === "create");
    expect(model.newMenu.filter((entry) => entry.id !== "create-chooser")).toEqual(
      create?.links ?? [],
    );
  });

  it("offers nothing for roles the contract does not know (deny by default)", () => {
    expect(sidebarFor(["superuser"], [])).toEqual({ groups: [], newMenu: [] });
  });
});

/** "[Group] (read only): a, b; Sub: c" — brackets mark a group folded by default. */
function describeSidebar(model: SidebarModel): string[] {
  return model.groups.map((group) => {
    const label = (entry: ReturnType<typeof groupEntries>[number]) =>
      entry.kind === "queue"
        ? entry.queue.kind === "group"
          ? entry.queue.name
          : t(`home.nav.queue.${entry.queue.kind}`)
        : t(entry.labelKey, entry.labelParams);
    const title = group.defaultOpen ? t(group.labelKey) : `[${t(group.labelKey)}]`;
    const parts = [
      group.entries.map(label).join(", "),
      ...group.subgroups.map((sub) => `${t(sub.labelKey)}: ${sub.entries.map(label).join(", ")}`),
    ].filter((part) => part !== "");
    return `${title}${group.readOnly ? " (read only)" : ""}: ${parts.join("; ")}`;
  });
}

function entryCount(model: SidebarModel): { entries: number; folded: number } {
  const count = (groups: SidebarModel["groups"]) =>
    groups.reduce((sum, group) => sum + groupEntries(group).length, 0);
  return {
    entries: count(model.groups),
    folded: count(model.groups.filter((group) => !group.defaultOpen)),
  };
}

/** FT-092: Signals and Suppressions for the roles that read them. */
const MY_WORK_8 =
  "My work: Assigned to me, Approvals, Involving me, Requested by me, Watching, Shift handovers, Signals, Suppressions";
const COMPLIANCE = "Compliance: NIS2 measures, Reporting deadlines";
const PORTAL =
  "Start, Report a security issue, Request access, Request a firewall rule, My requests";
const SOC_TYPES = ["Incident", "Threat hunt", "Problem"];

/**
 * The sidebar of each demo user in backlog section 2. AN-041 adds the owning team's
 * insider cases (pfrei), the breach register and the legal holds (auditor1), and the CTI
 * sources in Platform.
 */
const SECTION_2: Record<
  DemoLogin,
  { sidebar: string[]; entries: number; folded: number; newMenu: string[] }
> = {
  avogel: {
    sidebar: [
      "My work: Assigned to me, Involving me, Requested by me, Watching, Shift handovers, Signals, Suppressions",
      COMPLIANCE,
      "Detection and response: SOC L1",
    ],
    entries: 10,
    folded: 0,
    newMenu: [...SOC_TYPES, "All work item types…"],
  },
  rkeller: {
    sidebar: [
      MY_WORK_8,
      COMPLIANCE,
      "Detection and response: SOC L2, Malware Analysis",
      `[Portal]: ${PORTAL}`,
    ],
    entries: 17,
    folded: 5,
    newMenu: [...SOC_TYPES, "Vulnerability", "All work item types…"],
  },
  pfrei: {
    sidebar: [
      `${MY_WORK_8}, Insider risk cases`,
      COMPLIANCE,
      "Detection and response: SOC L2, SOC Leads, Insider Risk",
      "[Platform]: Capabilities, Pipeline, Topology, CTI sources, Access configuration, Automation rules, Tag catalog",
    ],
    entries: 21,
    folded: 7,
    newMenu: [...SOC_TYPES, "Vulnerability", "Advisory", "Exception", "All work item types…"],
  },
  msteiner: {
    sidebar: [
      "My work: Assigned to me, Approvals, Involving me, Requested by me, Watching, Signals",
      `${COMPLIANCE}; Owner review: Access configuration`,
      "Network and firewall: Network Security",
    ],
    entries: 10,
    folded: 0,
    newMenu: [
      "Firewall change",
      "Firewall request",
      "Access request",
      "Service request",
      "Finding",
      "All work item types…",
    ],
  },
  auditor1: {
    sidebar: [
      "My work: Assigned to me, Involving me, Requested by me, Shift handovers, Signals, Suppressions",
      "Compliance: Audit trail, Breach register, Legal holds, NIS2 measures, Reporting deadlines; Owner review: Access configuration",
      "[Detection and response] (read only): SOC L1, SOC L2, SOC Leads, Insider Risk, Malware Analysis",
      "[Network and firewall] (read only): Network Security",
      "[Identity] (read only): Identity & Access Management, IT Service Desk",
      "[Exposure] (read only): Vulnerability Management",
      "[Platform] (read only): Capabilities, Pipeline, Topology, CTI sources",
    ],
    entries: 25,
    folded: 13,
    newMenu: [],
  },
  admin1: {
    sidebar: [
      "Platform: Capabilities, Pipeline, Topology, CTI sources, Access configuration, Automation rules",
    ],
    entries: 6,
    folded: 0,
    newMenu: [],
  },
  jmeier: {
    sidebar: [`Portal: ${PORTAL}`, "My work: Approvals, Involving me, Requested by me, Watching"],
    entries: 9,
    folded: 0,
    newMenu: [],
  },
};

describe("the sidebar per demo user (backlog section 2)", () => {
  it.each(Object.keys(SECTION_2) as DemoLogin[])("matches section 2 for %s", (login) => {
    const person = DEMO_PEOPLE[login];
    const model = sidebarFor(person.roles, person.groupIds);
    const expected = SECTION_2[login];
    expect(describeSidebar(model)).toEqual(expected.sidebar);
    expect(entryCount(model)).toEqual({ entries: expected.entries, folded: expected.folded });
    expect(model.newMenu.map((entry) => t(entry.labelKey))).toEqual(expected.newMenu);
  });

  it.each(Object.keys(SECTION_2) as DemoLogin[])(
    "uses the realm's teams and eligible roles for %s",
    (login) => {
      const person = DEMO_PEOPLE[login];
      const user = REALM_USERS.find((candidate) => candidate.username === login);
      expect(user, login).toBeDefined();
      expect(sorted((user?.groups ?? []).map((path) => path.replace(/^\//, "")))).toEqual(
        sorted(person.groupIds),
      );
      for (const role of person.roles) expect(user?.realmRoles).toContain(role);
    },
  );

  it("aligns the team fixture with the nine seeded teams and their topics", () => {
    expect(TEAMS.map((queue) => [queue.id, queue.topic])).toEqual([
      ["soc-l1", "detection_response"],
      ["soc-l2", "detection_response"],
      ["soc-leads", "detection_response"],
      ["insider-risk", "detection_response"],
      ["malware-analysis", "detection_response"],
      ["network-security", "network_firewall"],
      ["iam", "identity"],
      ["service-desk", "identity"],
      ["vulnerability-management", "exposure"],
    ]);
  });

  it("shows a folded group's total and opens the groups with the person's own teams, also a topic the auditor reads", () => {
    const auditor = sidebarFor(DEMO_PEOPLE.auditor1.roles, DEMO_PEOPLE.auditor1.groupIds);
    const detection = auditor.groups.find((group) => group.id === "detection_response");
    expect(detection?.total).toBe(9 + 7 + 3 + 2 + 1);
    expect(auditor.groups.find((group) => group.id === "platform")?.total).toBe(0);
    const vm = sidebarFor(["analyst_l2"], ["vulnerability-management", "network-security"]);
    expect(vm.groups.map((group) => [group.id, group.defaultOpen])).toEqual([
      ["myWork", true],
      ["compliance", true],
      ["network_firewall", true],
      ["exposure", true],
    ]);
  });

  it("names the frameworks page after the one framework, else Control frameworks", () => {
    const label = (frameworks: { name: string }[] | undefined) => {
      const model = groupSidebar(menuFor(["analyst_l1"], []), {
        roles: ["analyst_l1"],
        groupIds: [],
        frameworks,
      });
      const entry = model.groups
        .flatMap(groupEntries)
        .find((candidate) => candidate.kind === "page" && candidate.id === "compliance-frameworks");
      return entry?.kind === "page" ? t(entry.labelKey, entry.labelParams) : undefined;
    };
    expect(label(FRAMEWORKS)).toBe("NIS2 measures");
    expect(label([...FRAMEWORKS, { name: "DORA ICT risk management" }])).toBe("Control frameworks");
    expect(label([])).toBe("Control frameworks");
    const whileTheListLoadsOrAfterItFailed = undefined;
    expect(label(whileTheListLoadsOrAfterItFailed)).toBe("Control frameworks");
  });

  it("keeps every Platform page in one table that NB-070 can replace", () => {
    const ids = PLATFORM_LAYOUT.flatMap((slot) => slot.pageIds);
    expect(new Set(ids).size).toBe(ids.length);
    const lead = sidebarFor(DEMO_PEOPLE.pfrei.roles, DEMO_PEOPLE.pfrei.groupIds);
    const platform = lead.groups.find((group) => group.id === "platform");
    expect(platform === undefined ? [] : sorted(groupEntries(platform).map(entryId))).toEqual(
      sorted(ids),
    );
  });
});

describe("the analyst run's pages in the sidebar (AN-041)", () => {
  /** A realm person's sidebar with `roles` active (HR and Legal: their case role). */
  function sidebarOf(login: string, roles: string[]): string[] {
    const user = REALM_USERS.find((candidate) => candidate.username === login);
    expect(user, login).toBeDefined();
    for (const role of roles) expect(user?.realmRoles, login).toContain(role);
    const groupIds = (user?.groups ?? []).map((path) => path.replace(/^\//, ""));
    return describeSidebar(sidebarFor(roles, groupIds));
  }

  it("gives a DPO the breach register in Compliance", () => {
    for (const login of ["nmarti", "abrunold", "lschmit", "pwagner"]) {
      expect(sidebarOf(login, ["approver"]), login).toEqual([
        "My work: Assigned to me, Approvals, Involving me, Requested by me, Watching, Signals",
        "Compliance: Breach register, NIS2 measures, Reporting deadlines; Owner review: Access configuration",
      ]);
    }
  });

  it("gives an approver outside the DPO teams no breach register", () => {
    for (const login of ["msteiner", "rhuber", "sbrunner"]) {
      expect(sidebarOf(login, ["approver"]).join("\n"), login).not.toContain("Breach register");
    }
  });

  it("gives HR its insider cases in My work, and nothing else of the analyst run", () => {
    expect(sidebarOf("hbaer", ["hr_case_officer"])).toEqual([
      "My work: Insider risk cases",
      COMPLIANCE,
    ]);
  });

  it("gives Legal its insider cases and the legal holds", () => {
    for (const login of ["ylang", "mkessler"]) {
      expect(sidebarOf(login, ["legal_counsel"]), login).toEqual([
        "My work: Insider risk cases",
        "Compliance: Legal holds, NIS2 measures, Reporting deadlines",
      ]);
    }
  });

  it("opens each new entry on its own page (the current-page rule)", () => {
    const user = REALM_USERS.find((candidate) => candidate.username === "auditor1");
    const groupIds = (user?.groups ?? []).map((path) => path.replace(/^\//, ""));
    const auditor = sidebarFor(["auditor"], groupIds);
    expect(currentEntry(auditor, "/breaches/register")).toBe("breach-register");
    expect(currentEntry(auditor, "/legal-holds")).toBe("legal-holds");
    expect(currentEntry(auditor, "/cti/instances")).toBe("cti-instances");
    expect(groupOf(auditor, "cti-instances")).toBe("platform");
    const hr = sidebarFor(["hr_case_officer"], ["hr-er"]);
    expect(currentEntry(hr, "/insider-cases")).toBe("insider-cases");
    const casePageMarksTheListBackToTheOtherCases = currentEntry(
      hr,
      "/insider-cases/SEC-ITP-48201",
    );
    expect(casePageMarksTheListBackToTheOtherCases).toBe("insider-cases");
  });
});

describe("HR and Legal in internal audit's sidebar (AN-063)", () => {
  /** The teams the demo seed adds to the nine: the DPO teams and HR and Legal (topic data). */
  const MORE_TEAMS: readonly Queue[] = [
    ["dpo-ch", "DPO Switzerland", "data_protection"],
    ["dpo-eu", "DPO EU subsidiary", "data_protection"],
    ["hr-er", "HR Employee Relations", "hr_legal"],
    ["legal", "Legal", "hr_legal"],
  ].map(([id, name, topic]) => ({
    id: id ?? "",
    name: name ?? "",
    kind: "group",
    capability: "ticketing",
    groupId: id ?? "",
    topic: topic === "hr_legal" ? "hr_legal" : "data_protection",
    count: 0,
  }));

  function auditorSidebar(): SidebarModel {
    const { roles, groupIds } = DEMO_PEOPLE.auditor1;
    const queues = [...serverQueues(roles, groupIds), ...MORE_TEAMS];
    const menu = buildMenu({ roles, groupIds, queues, approvalsCount: 2 });
    return groupSidebar(menu, { roles, groupIds, frameworks: FRAMEWORKS });
  }

  it("shows HR and Legal in their own group, each team once, never under Detection and response", () => {
    const lines = describeSidebar(auditorSidebar());
    expect(lines).toContain("[HR and Legal] (read only): HR Employee Relations, Legal");
    expect(lines).toContain("[Data protection] (read only): DPO EU subsidiary, DPO Switzerland");
    const detection = lines.find((line) => line.startsWith("[Detection and response]"));
    expect(detection).toBe(
      "[Detection and response] (read only): SOC L1, SOC L2, SOC Leads, Insider Risk, Malware Analysis",
    );
    const hrTeamLines = lines.filter((line) => line.includes("HR Employee Relations"));
    expect(hrTeamLines.length).toBe(1);
    /** The Legal team once; "Legal holds" in Compliance is a page, not the team. */
    const legalTeamLines = lines.filter((line) => /(: |, )Legal(,|$)/.test(line));
    expect(legalTeamLines.length).toBe(1);
  });

  it("places the group after the other topics, in contract order", () => {
    const ids = auditorSidebar().groups.map((group) => group.id);
    expect(ids.indexOf("hr_legal")).toBe(ids.indexOf("data_protection") + 1);
    expect(ids.indexOf("hr_legal")).toBeLessThan(ids.indexOf("platform"));
  });
});

function entryId(entry: ReturnType<typeof groupEntries>[number]): string {
  return entry.kind === "queue" ? `queue:${entry.queue.id}` : entry.id;
}

describe("the current page", () => {
  const rkeller = sidebarFor(DEMO_PEOPLE.rkeller.roles, DEMO_PEOPLE.rkeller.groupIds);
  const pfrei = sidebarFor(DEMO_PEOPLE.pfrei.roles, DEMO_PEOPLE.pfrei.groupIds);

  it("is the entry whose page is open, including pages below it", () => {
    expect(currentEntry(rkeller, "/queues/soc-l2")).toBe("queue:soc-l2");
    expect(currentEntry(rkeller, "/approvals")).toBe("approvals");
    expect(currentEntry(rkeller, "/compliance/frameworks/nis2-art21")).toBe(
      "compliance-frameworks",
    );
    expect(currentEntry(pfrei, "/admin/capabilities/detection/notebooks/gold/")).toBe(
      "admin-capabilities",
    );
  });

  it("prefers the longest match: Start only on the portal start page", () => {
    expect(currentEntry(rkeller, "/portal")).toBe("portal-start");
    expect(currentEntry(rkeller, "/portal/report")).toBe("portal-report");
    expect(currentEntry(rkeller, "/portalx")).toBeUndefined();
  });

  it("marks the team queue of an open work item, and nothing for a team the person lacks or no team", () => {
    expect(currentEntry(rkeller, "/tickets/SEC-INC-48213", "soc-l2")).toBe("queue:soc-l2");
    expect(currentEntry(rkeller, "/tickets/SEC-INC-48213", "iam")).toBeUndefined();
    expect(currentEntry(rkeller, "/tickets/SEC-INC-48213", null)).toBeUndefined();
    expect(currentEntry(rkeller, "/", "soc-l2")).toBeUndefined();
  });

  it("names the group that holds it, even a group folded by default", () => {
    expect(groupOf(rkeller, currentEntry(rkeller, "/portal/requests"))).toBe("portal");
    expect(groupOf(pfrei, currentEntry(pfrei, "/admin/tags"))).toBe("platform");
    expect(groupOf(rkeller, undefined)).toBeUndefined();
  });
});

describe("a team queue without a topic (RD-001 contract)", () => {
  const roles = ["analyst_l2"];
  const stray: Queue = {
    id: "stray",
    name: "Stray team",
    kind: "group",
    capability: "detection",
    groupId: "stray",
    topic: null,
    count: 3,
  };
  const menu = buildMenu({ roles, groupIds: ["stray"], queues: [stray, ...TEAMS] });

  it("fails loudly in dev", () => {
    expect(() => groupSidebar(menu, { roles, groupIds: ["stray"], missingTopic: "throw" })).toThrow(
      TopicContractError,
    );
  });

  it("lands at the end of My work in production, so it never disappears", () => {
    const model = groupSidebar(menu, { roles, groupIds: ["stray"], missingTopic: "fallback" });
    const myWork = model.groups.find((group) => group.id === "myWork");
    expect(myWork === undefined ? undefined : groupEntries(myWork).map(entryId).at(-1)).toBe(
      "queue:stray",
    );
  });
});
