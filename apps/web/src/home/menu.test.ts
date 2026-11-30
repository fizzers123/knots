// @vitest-environment node -- reads the realm export, the rbac files and the e2e users from disk
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { connectorAccess } from "../connectors/permissions";
import { CREATABLE_TYPES } from "../create/creatable";
import { readsHolds } from "../legal-holds/model";
import { serverQueues } from "../shell/test/demoWorld";
import {
  buildMenu,
  CASE_ROLES as MENU_CASE_ROLES,
  DPO_TEAMS,
  INSIDER_CASES_PATH,
  INSIDER_INVESTIGATORS,
  INSIDER_TEAMS,
  readsBreachRegister,
  readsCtiInstances,
  readsLegalHolds,
  worksInsiderCases,
  type MenuLink,
  type MenuSection,
} from "./menu";
import { allows, hasBusinessRole, knownRoles, ROLE_ACTIONS } from "./policy";

const REALM = resolve(import.meta.dirname, "../../../../infra/keycloak/import/vibesoar-realm.json");

interface RealmUser {
  username: string;
  realmRoles?: string[];
  groups?: string[];
  attributes?: { knots_default_role?: string[] };
}

/**
 * ADR 0029 IR3 (AN-026): HR and Legal are eligible for a case role only. The shipped `rbac`
 * version configures none (deny by default); under the analyst version
 * (`config/rbac/next/`) they activate it with step-up (AN-045: never by default).
 */
const CASE_ROLES = ["hr_case_officer", "legal_counsel"];

/** Least privileged first (LV-040 R1, `vibesoar_policy.roles.ROLE_ORDER`). */
const ROLE_ORDER = [
  "employee",
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "approver",
  "soc_lead",
  "auditor",
  "platform_admin",
];

/**
 * The roles whose activation needs step-up (`activation.yaml` `stepUp`, the analyst
 * version's list): AN-045, none of them ever opens by default.
 */
const STEP_UP = [
  "approver",
  "incident_responder",
  "soc_lead",
  "auditor",
  "platform_admin",
  "hr_case_officer",
  "legal_counsel",
];

/**
 * The roles a session starts with (LV-040 R1, AN-045): realm roles are eligibility; a
 * sign-in activates `employee` (when eligible) and the default role only, which is never a
 * role that needs step-up (the IdP's `knots_default_role` included).
 */
function startRoles(user: RealmUser): string[] {
  const eligible = (user.realmRoles ?? []).filter((role) => !STEP_UP.includes(role));
  const preferred = user.attributes?.knots_default_role?.[0];
  const fallback = ROLE_ORDER.find((role) => eligible.includes(role));
  const chosen = preferred !== undefined && eligible.includes(preferred) ? preferred : fallback;
  const roles = new Set(eligible.includes("employee") ? ["employee"] : []);
  if (chosen !== undefined) roles.add(chosen);
  return [...roles];
}

/**
 * The roles a person works in: the sign-in roles when they hold a business role, else
 * those plus the first eligible role they switch on with its step-up (AN-045: sbrunner,
 * the DPOs, the auditor, the admins, HR and Legal).
 */
function workRoles(user: RealmUser, signIn: string[]): string[] {
  if (signIn.some((role) => role !== "employee")) return signIn;
  const order = [...ROLE_ORDER, ...CASE_ROLES];
  const first = order.find((role) => role !== "employee" && user.realmRoles?.includes(role));
  return first === undefined ? signIn : [...signIn, first];
}

/**
 * The demo users of the Keycloak realm export, with the roles they sign in and work with.
 * KN-021 acceptance: every demo user, including the employee-only `jmeier` and the platform
 * admin `admin1` (no business data), gets a non-empty, useful menu, and each role sees only
 * the sections the policy lets it use.
 */
const USERS = (JSON.parse(readFileSync(REALM, "utf8")) as { users: RealmUser[] }).users.map(
  (user) => {
    const roles = startRoles(user);
    return {
      id: user.username,
      roles,
      working: workRoles(user, roles),
      eligible: user.realmRoles ?? [],
      groupIds: (user.groups ?? []).map((path) => path.replace(/^\//, "")),
    };
  },
);

const linkId = (link: MenuLink): string =>
  link.kind === "queue" ? `queue:${link.queue.id}` : link.id;

/** Every page of the menu, in its links and in its groups (BD-007 groups pages by layer). */
function pageIds(sections: readonly MenuSection[]): string[] {
  return sections.flatMap((s) =>
    [...s.links, ...s.groups.flatMap((g) => g.links)].flatMap((link) =>
      link.kind === "page" ? [link.id] : [],
    ),
  );
}

/** `{ section: [links…, group:links…] }` for compact expectations. */
function summary(sections: readonly MenuSection[]): Record<string, string[]> {
  return Object.fromEntries(
    sections.map((section) => [
      section.id,
      [
        ...section.links.map(linkId),
        ...section.groups.flatMap((group) => group.links.map((l) => `${group.id}/${linkId(l)}`)),
      ],
    ]),
  );
}

/** The menu of `userId` at sign-in, or with `roles` active (after switching, LV-040). */
function menuOf(userId: string, roles?: string[]) {
  const user = USERS.find((u) => u.id === userId);
  if (user === undefined) throw new Error(`${userId} is not in the realm export`);
  const active = roles ?? user.roles;
  return buildMenu({ ...user, roles: active, queues: serverQueues(active, user.groupIds) });
}

/** The menu of `userId` in the roles they work in (after activating one, AN-045). */
function workMenu(userId: string) {
  const user = USERS.find((u) => u.id === userId);
  if (user === undefined) throw new Error(`${userId} is not in the realm export`);
  return menuOf(userId, user.working);
}

/** AN-045: the realm's people whose eligible roles all need step-up. */
const NO_ROLE_AT_SIGN_IN = [
  "msteiner",
  "rhuber",
  "auditor1",
  "admin1",
  "kzimmermann",
  "admin2",
  "sbrunner",
  "nmarti",
  "abrunold",
  "lschmit",
  "pwagner",
  "hbaer",
  "ylang",
  "mkessler",
];

const MY_INVOLVEMENT = ["queue:involved", "queue:requested_by_me", "queue:watching"];
const COMPLIANCE = ["compliance-frameworks", "compliance-reporting"];

describe("the menu per demo user", () => {
  it("covers the realm's users", () => {
    expect(USERS.map((u) => u.id)).toEqual(
      expect.arrayContaining(["rkeller", "avogel", "msteiner", "auditor1", "admin1", "jmeier"]),
    );
  });

  it("starts exactly the step-up-only people with no role (AN-045)", () => {
    const idle = USERS.filter((u) => u.roles.length === 0).map((u) => u.id);
    expect(idle.sort()).toEqual([...NO_ROLE_AT_SIGN_IN].sort());
    for (const user of USERS) {
      if (NO_ROLE_AT_SIGN_IN.includes(user.id)) {
        expect(user.working, user.id).toHaveLength(1);
        expect(STEP_UP, user.id).toContain(user.working[0]);
      } else expect(user.working, user.id).toEqual(user.roles);
    }
  });

  it.each(USERS.map((u) => u.id))("is non-empty and has links for %s", (userId) => {
    if (NO_ROLE_AT_SIGN_IN.includes(userId)) expect(menuOf(userId)).toEqual([]);
    const sections = workMenu(userId);
    expect(sections.length).toBeGreaterThan(0);
    expect(
      sections.flatMap((s) => [...s.links, ...s.groups.flatMap((g) => g.links)]).length,
    ).toBeGreaterThan(1);
  });

  it("gives an analyst (rkeller, analyst_l2) cases, handovers, the inbox, compliance and the portal of the always active employee role (LV-040 R8)", () => {
    expect(summary(menuOf("rkeller"))).toEqual({
      myWork: [
        "queue:mine",
        "approvals",
        "shift-handovers",
        "signals",
        "suppressions",
        "my-teams/queue:malware-analysis",
        "my-teams/queue:soc-l2",
      ],
      involved: MY_INVOLVEMENT,
      create: ["create-incident", "create-threat_hunt", "create-problem", "create-vulnerability"],
      compliance: COMPLIANCE,
      portal: ["portal-report", "portal-access", "portal-firewall", "portal-requests"],
    });
  });

  it("gives SOC L1 (avogel) cases but no approvals inbox", () => {
    expect(summary(menuOf("avogel"))).toEqual({
      myWork: ["queue:mine", "shift-handovers", "signals", "suppressions", "my-teams/queue:soc-l1"],
      involved: MY_INVOLVEMENT,
      create: ["create-incident", "create-threat_hunt", "create-problem"],
      compliance: COMPLIANCE,
    });
  });

  it("gives an approver (msteiner) approvals, requests and findings", () => {
    const menuAtSignIn = menuOf("msteiner");
    expect(menuAtSignIn).toEqual([]);
    /**
     * One "Approvals" entry for the approvals queue and the inbox page together. FT-092:
     * Signals, the ones of the work items they read (`signal.read: linked`); no
     * Suppressions (no `suppression.read`).
     */
    const myWork = ["queue:mine", "approvals", "signals", "my-teams/queue:network-security"];
    /** CF-030: approvers approve wider access changes as the owner team; the API decides who is in it. */
    const compliance = ["admin-access-config", ...COMPLIANCE];
    expect(summary(workMenu("msteiner"))).toEqual({
      myWork,
      involved: MY_INVOLVEMENT,
      create: [
        "create-firewall_change",
        "create-firewall_request",
        "create-access_request",
        "create-service_request",
        "create-finding",
      ],
      compliance,
    });
  });

  /**
   * Internal audit opens the audit trail from the compliance section (WP4's page). Which
   * logic decides in PROD is audit evidence: the capability page, read only. GP-011: the
   * topology (the live star), read only, next to it. CF-030: the versioned access rules,
   * their evidence and the rules in force at a time. LY-021: Admin → Layers (counts per
   * layer and source, seals), read only. BD-007: the pipeline pages under their layer, after
   * the compliance pages. NB-070: Connectors merged into the capability pages (ADR 0021
   * section 8). AN-041: the breach register and the legal holds (ADR 0028 PD4, ADR 0029
   * IR7), and AN-036's CTI sources beside the capability page, read only.
   */
  const AUDITOR_COMPLIANCE = [
    "audit-trail",
    "breach-register",
    "legal-holds",
    "admin-capabilities",
    "admin-layers",
    "admin-topology",
    "cti-instances",
    "admin-access-config",
    ...COMPLIANCE,
  ];

  it("gives the auditor every team read only, and nothing to create or run", () => {
    const menuAtSignIn = menuOf("auditor1");
    expect(menuAtSignIn).toEqual([]);
    expect(summary(workMenu("auditor1"))).toEqual({
      myWork: ["queue:mine", "shift-handovers", "signals", "suppressions"],
      involved: ["queue:involved", "queue:requested_by_me"],
      teams: [
        "capability-detection/queue:soc-l1",
        "capability-detection/queue:soc-l2",
        "capability-orchestration/queue:soc-leads",
        "capability-firewall_policy/queue:network-security",
        "capability-identity/queue:iam",
        "capability-ueba/queue:insider-risk",
        "capability-sandbox/queue:malware-analysis",
        "capability-ticketing/queue:service-desk",
        "capability-ticketing/queue:vulnerability-management",
      ],
      compliance: AUDITOR_COMPLIANCE,
    });
  });

  it("gives the platform admin the pipeline only: automations and the capabilities", () => {
    const menuAtSignIn = menuOf("admin1");
    expect(menuAtSignIn).toEqual([]);
    /**
     * NB-070 (ADR 0021 section 8): Capabilities first; Sources, Connectors and Flows merged
     * into it, so no layer groups. AN-041: the CTI sources (`connector.read`).
     */
    const admin = [
      "admin-capabilities",
      "admin-layers",
      "admin-topology",
      "cti-instances",
      "admin-access-config",
    ];
    expect(summary(workMenu("admin1"))).toEqual({
      automations: ["automation-rules"],
      admin,
    });
  });

  it("gives pfrei no SOC lead items until she activates the role (LV-040 R1)", () => {
    const atSignIn = summary(menuOf("pfrei"));
    expect(atSignIn.admin).toBeUndefined();
    expect(atSignIn.automations).toBeUndefined();
  });

  it("gives the SOC lead (pfrei) exceptions and advisories, the insider cases of the owning team (AN-041), automations and admin", () => {
    const lead = ["analyst_l2", "incident_responder", "soc_lead"];
    expect(summary(menuOf("pfrei", lead))).toEqual({
      myWork: [
        "queue:mine",
        "approvals",
        "shift-handovers",
        "signals",
        "suppressions",
        "insider-cases",
        "my-teams/queue:insider-risk",
        "my-teams/queue:soc-l2",
        "my-teams/queue:soc-leads",
      ],
      involved: MY_INVOLVEMENT,
      create: [
        "create-incident",
        "create-threat_hunt",
        "create-problem",
        "create-vulnerability",
        "create-threat_advisory",
        "create-security_exception",
      ],
      compliance: COMPLIANCE,
      automations: ["automation-rules"],
      admin: [
        "admin-capabilities",
        "admin-layers",
        "admin-topology",
        "cti-instances",
        "admin-access-config",
        "admin-tags",
      ],
    });
  });

  it("gives an employee (jmeier) the portal first, the routed steps they decide as line manager or service owner under Approvals, and involvement", () => {
    const sections = menuOf("jmeier");
    expect(sections[0]?.id).toBe("portal");
    expect(summary(sections)).toEqual({
      portal: ["portal-report", "portal-access", "portal-firewall", "portal-requests"],
      myWork: ["approvals"],
      involved: MY_INVOLVEMENT,
    });
  });

  it("counts the approvals from the inbox, else from the approvals queue", () => {
    const user = USERS.find((u) => u.id === "msteiner");
    if (user === undefined) throw new Error("msteiner is not in the realm export");
    const queues = serverQueues(user.working, user.groupIds);
    const activatedApprover = { ...user, roles: user.working };
    const approvals = (sections: readonly MenuSection[]) =>
      sections.find((s) => s.id === "myWork")?.links.find((l) => linkId(l) === "approvals");
    const fromInbox = approvals(buildMenu({ ...activatedApprover, queues, approvalsCount: 3 }));
    expect(fromInbox).toMatchObject({ kind: "page", to: "/approvals", count: 3 });
    const fromQueueBeforeInboxLoads = approvals(buildMenu({ ...activatedApprover, queues }));
    expect(fromQueueBeforeInboxLoads).toMatchObject({ count: 1 });
    const withNothingKnownNoNumberRatherThanAWrongOne = approvals(
      buildMenu({ ...activatedApprover, queues: undefined }),
    );
    expect(withNothingKnownNoNumberRatherThanAWrongOne).not.toHaveProperty("count");
  });

  it("offers the audit trail to internal audit only", () => {
    for (const user of USERS) {
      const atSignInAndAfterActivation = [user.roles, user.working];
      for (const roles of atSignInAndAfterActivation) {
        const links = summary(
          buildMenu({ ...user, roles, queues: serverQueues(roles, user.groupIds) }),
        );
        const hasAudit = Object.values(links).some((ids) => ids.includes("audit-trail"));
        expect(hasAudit, user.id).toBe(roles.includes("auditor"));
      }
    }
  });

  it("shows the queue state only where queues are expected", () => {
    expect(workMenu("admin1").some((s) => s.queueStatus)).toBe(false);
    expect(menuOf("rkeller").find((s) => s.id === "myWork")?.queueStatus).toBe(true);
  });
});

describe("the menu against the policy, per role", () => {
  const ROLES = Object.keys(ROLE_ACTIONS);

  it.each(ROLES)("offers %s only the sections its policy actions allow", (role) => {
    const ids = buildMenu({ roles: [role], groupIds: [], queues: [] }).map((s) => s.id);
    const operator = role !== "auditor";
    const known = knownRoles([role]);
    expect(known).toHaveLength(1);
    const creatable = known.flatMap((name) => CREATABLE_TYPES[name]);
    expect(ids.includes("create")).toBe(creatable.length > 0);
    if (ids.includes("create")) expect(allows([role], "ticket.create")).toBe(true);
    expect(ids.includes("portal")).toBe(allows([role], "portal.create"));
    expect(ids.includes("compliance")).toBe(hasBusinessRole([role]));
    expect(ids.includes("automations")).toBe(operator && allows([role], "automation.read"));
    expect(ids.includes("admin")).toBe(
      operator && (allows([role], "source_stats.read") || allows([role], "flow.read")),
    );
    /** AN-041: the case roles' insider cases (`insider.case_read`, no team needed). */
    const worksCasesWithoutTeam = worksInsiderCases([role], []);
    expect(ids.includes("myWork")).toBe(
      allows([role], "ticket.read") ||
        allows([role], "action_run.decide") ||
        allows([role], "shift_handover.read") ||
        worksCasesWithoutTeam,
    );
  });

  it.each(ROLES)("offers %s the capability page exactly with flow.read (SM-021)", (role) => {
    const links = pageIds(buildMenu({ roles: [role], groupIds: [], queues: [] }));
    expect(links.filter((id) => id === "admin-capabilities")).toHaveLength(
      allows([role], "flow.read") ? 1 : 0,
    );
  });

  it.each(ROLES)("offers %s the topology exactly with flow.read (GP-011)", (role) => {
    const links = pageIds(buildMenu({ roles: [role], groupIds: [], queues: [] }));
    expect(links.filter((id) => id === "admin-topology")).toHaveLength(
      allows([role], "flow.read") ? 1 : 0,
    );
  });

  it.each(ROLES)(
    "offers %s access configuration exactly as the pipeline's rules (CF-030)",
    (role) => {
      const links = pageIds(buildMenu({ roles: [role], groupIds: [], queues: [] }));
      const readers = ["platform_admin", "soc_lead", "auditor", "approver"];
      expect(links.filter((id) => id === "admin-access-config")).toHaveLength(
        readers.includes(role) ? 1 : 0,
      );
    },
  );

  it.each(ROLES)(
    "offers %s no Sources, Connectors or Flows page: merged into Platform › Capabilities, their URLs redirect there (NB-070)",
    (role) => {
      const links = pageIds(buildMenu({ roles: [role], groupIds: [], queues: [] }));
      for (const merged of ["admin-sources", "admin-connectors", "admin-flows"]) {
        expect(links, `${role}: ${merged}`).not.toContain(merged);
      }
    },
  );

  it.each(ROLES)("offers %s Admin → Layers exactly with layers.read (LY-021)", (role) => {
    const links = pageIds(buildMenu({ roles: [role], groupIds: [], queues: [] }));
    const readers = ["platform_admin", "soc_lead", "auditor"];
    expect(links.filter((id) => id === "admin-layers")).toHaveLength(
      readers.includes(role) ? 1 : 0,
    );
  });

  it("ignores roles the contract does not know (deny by default)", () => {
    expect(buildMenu({ roles: ["superuser", "root"], groupIds: [], queues: [] })).toEqual([]);
  });
});

describe("the pipeline pages, from BD-007 to the capabilities (NB-070)", () => {
  const ROLES = Object.keys(ROLE_ACTIONS);
  const LEAD = ["analyst_l2", "incident_responder", "soc_lead"];
  const FRAMEWORKS = ["compliance:compliance-frameworks", "compliance:compliance-reporting"];
  const ADMIN = [
    "admin:admin-sources",
    "admin:admin-flows",
    "admin:admin-connectors",
    "admin:admin-capabilities",
    "admin:admin-topology",
    "admin:admin-layers",
    "admin:admin-access-config",
  ];
  const SOC_CREATE = [
    "create:create-incident",
    "create:create-threat_hunt",
    "create:create-problem",
    "create:create-vulnerability",
  ];
  const LEAD_PAGES = [
    "myWork:approvals",
    "myWork:shift-handovers",
    ...SOC_CREATE,
    "create:create-threat_advisory",
    "create:create-security_exception",
    ...FRAMEWORKS,
    "automations:automation-rules",
    ...ADMIN,
    "admin:admin-tags",
  ];
  /**
   * Every role's pages before BD-007 (`section:page`), taken from `buildMenu` on main before
   * the grouping. The grouping changes the order and the headings only, never this set.
   */
  const PAGES_BEFORE: Readonly<Record<string, readonly string[]>> = {
    analyst_l1: [
      "myWork:shift-handovers",
      "create:create-incident",
      "create:create-threat_hunt",
      "create:create-problem",
      ...FRAMEWORKS,
    ],
    analyst_l2: ["myWork:approvals", "myWork:shift-handovers", ...SOC_CREATE, ...FRAMEWORKS],
    incident_responder: [
      "myWork:approvals",
      "myWork:shift-handovers",
      ...SOC_CREATE,
      ...FRAMEWORKS,
    ],
    soc_lead: LEAD_PAGES,
    approver: [
      "myWork:approvals",
      "create:create-firewall_change",
      "create:create-firewall_request",
      "create:create-access_request",
      "create:create-service_request",
      "create:create-finding",
      "compliance:admin-access-config",
      ...FRAMEWORKS,
    ],
    auditor: [
      "myWork:shift-handovers",
      "compliance:audit-trail",
      "compliance:admin-capabilities",
      "compliance:admin-topology",
      "compliance:admin-layers",
      "compliance:admin-access-config",
      "compliance:admin-connectors",
      ...FRAMEWORKS,
    ],
    platform_admin: ["automations:automation-rules", ...ADMIN],
    employee: [
      "portal:portal-report",
      "portal:portal-access",
      "portal:portal-firewall",
      "portal:portal-requests",
    ],
    /**
     * AN-020: business roles for clearance, so the reference frameworks only; their insider
     * and legal hold pages come with AN-025.
     */
    hr_case_officer: [...FRAMEWORKS],
    legal_counsel: [...FRAMEWORKS],
    [LEAD.join("+")]: LEAD_PAGES,
  };

  /** `section:page` of every page link, sorted: where each page is, not in which order. */
  function pageSet(roles: readonly string[]): string[] {
    return buildMenu({ roles, groupIds: [], queues: [] })
      .flatMap((s) =>
        [...s.links, ...s.groups.flatMap((g) => g.links)].flatMap((link) =>
          link.kind === "page" ? [`${s.id}:${link.id}`] : [],
        ),
      )
      .sort();
  }

  /** FT-092: the signal and suppression pages, for the roles that read them, since. */
  const READS_BOTH = ["myWork:signals", "myWork:suppressions"];
  /**
   * AN-041: the analyst run's pages, without teams (so no DPO team, no owning team): the
   * CTI sources for `connector.read`, the register and the holds for internal audit, the
   * insider cases for HR and Legal, the holds for Legal.
   */
  const ADDED_SINCE: Readonly<Record<string, readonly string[]>> = {
    analyst_l1: READS_BOTH,
    analyst_l2: READS_BOTH,
    incident_responder: READS_BOTH,
    soc_lead: [...READS_BOTH, "admin:cti-instances"],
    approver: ["myWork:signals"],
    auditor: [
      ...READS_BOTH,
      "compliance:breach-register",
      "compliance:legal-holds",
      "compliance:cti-instances",
    ],
    platform_admin: ["admin:cti-instances"],
    employee: [],
    hr_case_officer: ["myWork:insider-cases"],
    legal_counsel: ["myWork:insider-cases", "compliance:legal-holds"],
    [LEAD.join("+")]: [...READS_BOTH, "admin:cti-instances"],
  };

  it("covers every role of the policy", () => {
    expect(Object.keys(PAGES_BEFORE).sort()).toEqual([...ROLES, LEAD.join("+")].sort());
    expect(Object.keys(ADDED_SINCE).sort()).toEqual([...ROLES, LEAD.join("+")].sort());
  });

  /** The three pages merged into Platform › Capabilities (ADR 0021 section 8). */
  const MERGED = ["admin-sources", "admin-connectors", "admin-flows"];

  it.each([...ROLES, LEAD.join("+")])(
    "keeps exactly the pages %s saw before, except the three merged into Capabilities, found in the same section",
    (name) => {
      const before = PAGES_BEFORE[name];
      expect(before, name).toBeDefined();
      const kept = (before ?? []).filter((entry) => !MERGED.includes(entry.split(":")[1] ?? ""));
      for (const entry of before ?? []) {
        const [section, id] = entry.split(":");
        if (MERGED.includes(id ?? ""))
          expect(kept).toContain(`${section ?? ""}:admin-capabilities`);
      }
      expect(pageSet(name.split("+"))).toEqual([...kept, ...(ADDED_SINCE[name] ?? [])].sort());
    },
  );

  it("lists Admin in the order of ADR 0021 section 8, without layer groups", () => {
    const admin = workMenu("admin1").find((s) => s.id === "admin");
    expect(admin?.groups).toEqual([]);
    expect(admin?.links.map((l) => (l.kind === "page" ? l.id : ""))).toEqual([
      "admin-capabilities",
      "admin-layers",
      "admin-topology",
      "cti-instances",
      "admin-access-config",
    ]);
  });

  it.each(ROLES)("gives %s no layer group anywhere", (role) => {
    for (const section of buildMenu({ roles: [role], groupIds: [], queues: [] })) {
      expect(
        section.groups.filter((g) => g.id.startsWith("layer-")),
        role,
      ).toEqual([]);
    }
  });
});

const ROOT = resolve(import.meta.dirname, "../../../..");
const NEXT = resolve(ROOT, "config/rbac/next");

/**
 * `DEMO_USERS` of `e2e/src/users.ts` (the people spec 07 signs in), read as text: the web
 * tests do not import the e2e package.
 */
const DEMO_USERS: readonly string[] = (() => {
  const text = readFileSync(resolve(ROOT, "e2e/src/users.ts"), "utf8");
  const list = /export const DEMO_USERS = \[([\s\S]*?)\] as const;/.exec(text)?.[1] ?? "";
  return [...list.matchAll(/^\s*"([a-z0-9]+)",/gm)].map((m) => m[1] ?? "");
})();

const ANALYST_PAGES = ["insider-cases", "breach-register", "legal-holds", "cti-instances"];

/**
 * The analyst run's entries per demo person, with the roles they work in under the analyst
 * `rbac` version: the sign-in roles, and for HR and Legal their case role (eligible only
 * for it; before the version they have no session role and no menu at all).
 */
const ANALYST_ENTRIES: Readonly<Record<string, readonly string[]>> = {
  rkeller: [],
  avogel: [],
  /** An approver of Network Security: no DPO team. */
  msteiner: [],
  rhuber: [],
  auditor1: ["breach-register", "legal-holds", "cti-instances"],
  admin1: ["cti-instances"],
  /** SOC L2 of Insider Risk, the owning team. */
  pfrei: ["insider-cases"],
  kzimmermann: ["cti-instances"],
  admin2: ["cti-instances"],
  jmeier: [],
  tmeyer: [],
  droth: [],
  nammann: [],
  nmarti: ["breach-register"],
  abrunold: ["breach-register"],
  lschmit: ["breach-register"],
  pwagner: ["breach-register"],
  hbaer: ["insider-cases"],
  ylang: ["insider-cases", "legal-holds"],
  mkessler: ["insider-cases", "legal-holds"],
  /** AN-047: the cid-cleared investigator of Insider Risk. */
  esutter: ["insider-cases"],
};

/**
 * The roles a person works in under the analyst version: the sign-in roles, or the role
 * they activate with step-up (AN-045; HR and Legal: their case role once it exists).
 */
function analystRoles(userId: string): string[] {
  const user = USERS.find((u) => u.id === userId);
  if (user === undefined) throw new Error(`${userId} is not in the realm export`);
  return user.working;
}

function analystPages(userId: string, roles = analystRoles(userId)): string[] {
  return pageIds(menuOf(userId, roles)).filter((id) => ANALYST_PAGES.includes(id));
}

describe("the analyst run's pages in the menu (AN-041), per demo person", () => {
  it("covers exactly the people spec 07 signs in", () => {
    expect(DEMO_USERS.length).toBeGreaterThanOrEqual(20);
    expect(Object.keys(ANALYST_ENTRIES).sort()).toEqual([...DEMO_USERS].sort());
  });

  it.each(DEMO_USERS)("offers %s exactly the analyst pages it reads", (userId) => {
    expect(analystPages(userId).sort()).toEqual([...(ANALYST_ENTRIES[userId] ?? [])].sort());
  });

  it.each(DEMO_USERS)(
    "offers %s at sign-in only what the sign-in roles read (AN-045)",
    (userId) => {
      const user = USERS.find((u) => u.id === userId);
      if (user === undefined) throw new Error(`${userId} is not in the realm export`);
      const atSignIn = analystPages(userId, user.roles).sort();
      if (NO_ROLE_AT_SIGN_IN.includes(userId)) expect(atSignIn).toEqual([]);
      else expect(atSignIn).toEqual([...(ANALYST_ENTRIES[userId] ?? [])].sort());
    },
  );

  it.each(ANALYST_PAGES)("shows %s to its readers and to no other demo person", (pageId) => {
    const readers = DEMO_USERS.filter((u) => ANALYST_ENTRIES[u]?.includes(pageId));
    expect(readers.length, pageId).toBeGreaterThan(0);
    for (const userId of DEMO_USERS) {
      expect(analystPages(userId).includes(pageId), `${userId}: ${pageId}`).toBe(
        readers.includes(userId),
      );
    }
  });

  it("gives HR and Legal nothing before the analyst version: no session role", () => {
    for (const userId of ["hbaer", "ylang", "mkessler"]) expect(menuOf(userId)).toEqual([]);
  });

  it("gives an approver outside the DPO teams (sbrunner) no register (the floor, AN-040)", () => {
    expect(analystPages("sbrunner")).toEqual([]);
    expect(readsBreachRegister(["approver"], ["ciso-office"])).toBe(false);
    expect(readsBreachRegister(["approver"], ["dpo-eu"])).toBe(true);
    const teamAloneIsNoRight = readsBreachRegister(["analyst_l2"], ["dpo-ch"]);
    expect(teamAloneIsNoRight).toBe(false);
  });

  it("follows the role switched on: msteiner as auditor, pfrei as SOC lead", () => {
    expect(analystPages("msteiner", ["auditor"]).sort()).toEqual(
      ["breach-register", "cti-instances", "legal-holds"].sort(),
    );
    expect(analystPages("pfrei", ["analyst_l2", "incident_responder", "soc_lead"]).sort()).toEqual(
      ["cti-instances", "insider-cases"].sort(),
    );
  });

  it("gives the owning team's work only to its investigating roles", () => {
    expect(worksInsiderCases(["analyst_l1"], ["insider-risk"])).toBe(false);
    expect(worksInsiderCases(["auditor"], ["insider-risk"])).toBe(false);
    expect(worksInsiderCases(["analyst_l2"], ["soc-l2"])).toBe(false);
    for (const role of INSIDER_INVESTIGATORS) {
      expect(worksInsiderCases([role], ["insider-risk"]), role).toBe(true);
    }
  });

  it("puts each entry where its readers look, with its route and catalog label", () => {
    const link = (userId: string, id: string, roles?: string[]) =>
      menuOf(userId, roles ?? analystRoles(userId))
        .flatMap((s) => s.links.map((l) => ({ section: s.id, l })))
        .find(({ l }) => l.kind === "page" && l.id === id);
    expect(link("hbaer", "insider-cases")).toMatchObject({
      section: "myWork",
      l: { to: INSIDER_CASES_PATH, labelKey: "insider.stub.rows" },
    });
    expect(link("nmarti", "breach-register")).toMatchObject({
      section: "compliance",
      l: { to: "/breaches/register", labelKey: "breaches.register.title" },
    });
    expect(link("ylang", "legal-holds")).toMatchObject({
      section: "compliance",
      l: { to: "/legal-holds", labelKey: "legal-holds.title" },
    });
    expect(link("admin1", "cti-instances")).toMatchObject({
      section: "admin",
      l: { to: "/cti/instances", labelKey: "cti.instances.title" },
    });
    expect(link("auditor1", "cti-instances")).toMatchObject({ section: "compliance" });
  });

  it("ignores roles the contract does not know (deny by default)", () => {
    expect(readsBreachRegister(["dpo"], DPO_TEAMS)).toBe(false);
    expect(readsLegalHolds(["legal"])).toBe(false);
    expect(worksInsiderCases(["hr"], INSIDER_TEAMS)).toBe(false);
    expect(readsCtiInstances(["root"])).toBe(false);
  });
});

/** The roles of `roles.yaml` with their blocks (`actions`, `workByTicketType`, ...), after `extends`. */
function rbacRoles(): Map<string, Map<string, Set<string>>> {
  const roles = new Map<string, Map<string, Set<string>>>();
  const bases = new Map<string, string>();
  let role: string | undefined;
  let block: string | undefined;
  for (const line of readFileSync(resolve(NEXT, "roles.yaml"), "utf8").split("\n")) {
    const roleLine = /^ {2}([a-z0-9_]+):/.exec(line);
    const blockLine = /^ {4}([A-Za-z]+):(.*)$/.exec(line);
    const entry = /^ {6}([a-z0-9_.]+):/.exec(line);
    if (roleLine !== null) {
      role = roleLine[1];
      block = undefined;
      if (role !== undefined) roles.set(role, new Map());
    } else if (blockLine !== null && role !== undefined) {
      block = blockLine[1];
      const base = /^\s*([a-z0-9_]+)/.exec(blockLine[2] ?? "")?.[1];
      if (block === "extends" && base !== undefined) bases.set(role, base);
    } else if (entry !== null && role !== undefined && block !== undefined) {
      const blocks = roles.get(role);
      const keys = blocks?.get(block) ?? new Set<string>();
      keys.add(entry[1] ?? "");
      blocks?.set(block, keys);
    }
  }
  for (const [name, base] of bases) {
    for (const block of ["actions", "readByTicketType"]) {
      const own = roles.get(name)?.get(block) ?? new Set<string>();
      for (const key of roles.get(base)?.get(block) ?? []) own.add(key);
      roles.get(name)?.set(block, own);
    }
  }
  return roles;
}

function holders(block: string, key: string): string[] {
  return [...rbacRoles()]
    .filter(([, blocks]) => blocks.get(block)?.has(key) === true)
    .map(([name]) => name)
    .sort();
}

/** `key: [a, b]` on one line of a YAML file of the analyst version, after the line `under:`. */
function yamlList(file: string, key: string, under?: string): string[] {
  const text = readFileSync(resolve(NEXT, file), "utf8");
  const from = under === undefined ? 0 : text.indexOf(`\n${under}:`);
  expect(from, `${file}: ${under ?? ""}`).toBeGreaterThanOrEqual(0);
  const found = new RegExp(`\\b${key}: \\[([^\\]]*)\\]`).exec(text.slice(from));
  expect(found, `${file}: ${key}`).not.toBeNull();
  return (found?.[1] ?? "").split(",").map((item) => item.trim());
}

describe("the AN-041 readers against the analyst rbac version (config/rbac/next)", () => {
  const ROLES = Object.keys(ROLE_ACTIONS);
  const sortedCopy = (items: readonly string[]) => [...items].sort();

  it("reads the version's roles", () => {
    expect(sortedCopy([...rbacRoles().keys()])).toEqual(sortedCopy(ROLES));
  });

  it("names the DPO teams of groupBoundApprovers", () => {
    expect(sortedCopy(DPO_TEAMS)).toEqual(
      sortedCopy(yamlList("approvals.yaml", "groupBoundApprovers")),
    );
  });

  it("offers the register to breach.register_read and, in a DPO team, to the breach workers", () => {
    const direct = holders("actions", "breach.register_read");
    const workers = holders("workByTicketType", "data_breach");
    expect(direct).toEqual(["auditor"]);
    expect(workers).toEqual(["approver"]);
    for (const role of ROLES) {
      expect(readsBreachRegister([role], []), role).toBe(direct.includes(role));
      for (const team of DPO_TEAMS) {
        expect(readsBreachRegister([role], [team]), `${role} in ${team}`).toBe(
          direct.includes(role) || workers.includes(role),
        );
      }
    }
  });

  it("offers the legal holds to legal_hold.read, as the page itself does", () => {
    const readers = holders("actions", "legal_hold.read");
    expect(readers).toEqual(["auditor", "legal_counsel"]);
    for (const role of ROLES) {
      expect(readsLegalHolds([role]), role).toBe(readers.includes(role));
      expect(readsLegalHolds([role]), role).toBe(readsHolds({ id: "x", roles: [role] }));
    }
  });

  it("offers the CTI sources to connector.read, as the page itself does", () => {
    const readers = holders("actions", "connector.read");
    for (const role of ROLES) {
      expect(readsCtiInstances([role]), role).toBe(readers.includes(role));
      expect(readsCtiInstances([role]), role).toBe(connectorAccess([role]).read);
    }
  });

  it("offers the insider case work to the case roles and the owning team's investigators", () => {
    expect(holders("actions", "insider.case_read")).toEqual(sortedCopy(MENU_CASE_ROLES));
    expect(holders("workByTicketType", "insider_case")).toEqual(sortedCopy(INSIDER_INVESTIGATORS));
    expect(sortedCopy(INSIDER_INVESTIGATORS)).toEqual(
      sortedCopy(yamlList("attributes.yaml", "roles", "  insider")),
    );
    expect(sortedCopy(INSIDER_TEAMS)).toEqual(
      sortedCopy(yamlList("attributes.yaml", "grantedToTeams", "  insider")),
    );
  });
});
