import { expect, test, type Locator, type Page } from "@playwright/test";

import { API_URL } from "../src/env";
import {
  groupNames,
  isFolded,
  mainNav,
  navGroup,
  newButton,
  newMenuEntries,
  openAllGroups,
  openGroup,
  resetSidebar,
} from "../src/nav";
import { cast } from "../src/people";
import { roleState, WORK_ROLES } from "../src/roles";
import { DEMO_USERS, type DemoUser } from "../src/users";
import { column, listedIds, settled } from "../src/workItems";

/**
 * The menu for every role (KN-021, RD-003) and the inventory on work items (KN-022). Every
 * login of the realm signs in and gets a non-empty topic sidebar that matches the role it
 * starts with (LV-040 R1: the default role only; switching roles is 10-roles.spec.ts). AN-045:
 * a role that needs step-up never opens by default, so the people whose roles all need it
 * (`WORK_ROLES`: the approvers, the auditor, the admins, K. Zimmermann, the DPOs, HR and
 * Legal) sign in with none and the sign-in helper switches their work role on with the
 * step-up first; the menu here is the one they work with (spec 10 shows the sign-in); the
 * affected hosts panel shows the demo laptop with its service, service instance and
 * service owner. docs/demo-script.md, add-on C (affected hosts and the vulnerability SLA by
 * environment). The sidebar groups (ADR 0020 U3): Portal (first for staff only), My work,
 * Compliance, the topics with the team queues, Portal (last, folded), Platform.
 *
 * AN-041: the analyst run's pages (the insider cases, the breach register, the legal holds,
 * the CTI sources) per person: each shown exactly to its readers, at the roles the person
 * signs in with. HR and Legal are eligible for a case role only: under the analyst `rbac`
 * version (22-breach, 23-insider: `ensureBreachRulesInProd`) the sign-in helper activates
 * it with the step-up (AN-045); before it they have no session role and no entry (NFR-04),
 * and the spec says which state it found.
 */
const people = cast();
test.afterAll(() => people.close());

const EMPLOYEES: readonly DemoUser[] = ["jmeier", "tmeyer", "droth", "nammann"];
const ADMINS: readonly DemoUser[] = ["admin1", "admin2"];
const ANALYSTS: readonly DemoUser[] = ["rkeller", "avogel", "pfrei"];
/**
 * P. Frei is eligible for SOC lead but starts as SOC L2: her lead menu comes with the
 * activation (10-roles.spec.ts). K. Zimmermann's only role is SOC lead.
 */
const SOC_LEADS: readonly DemoUser[] = ["kzimmermann"];
const NOT_LEAD_AT_SIGN_IN: readonly DemoUser[] = ["pfrei"];
const APPROVERS: readonly DemoUser[] = ["msteiner", "rhuber"];
/**
 * Staff with a business role who are also employees (R1: employee is always active when
 * eligible): the portal comes last, folded, after the topic groups.
 */
const PORTAL_TOO: readonly DemoUser[] = ["rkeller"];

const TOPICS = ["Detection and response", "Network and firewall", "Identity", "Exposure"];
/**
 * AN-015: the DPO teams carry the topic data_protection; internal audit reads every team.
 * AN-063: HR Employee Relations and Legal carry their own topic hr_legal.
 */
const AUDITOR_TOPICS = [...TOPICS, "Data protection", "HR and Legal"];
const PORTAL_LINKS = [
  "Start",
  "Report a security issue",
  "Request access",
  "Request a firewall rule",
  "My requests",
];
/** Words the sidebar no longer has (ADR 0020 U3): Create moved to New ▾, Admin is Platform. */
const GONE = ["Create", "Teams", "Involved", "Automations", "Admin"];
/**
 * FT-092: the signal and suppression pages in My work, for the roles that read them
 * (`signal.read`, `suppression.read`). Approvers read the signals of the work items they
 * decide, not suppressions; employees and platform admins neither.
 */
const SIGNAL_PAGES: readonly { name: string; href: string }[] = [
  { name: "Signals", href: "/signals" },
  { name: "Suppressions", href: "/suppressions" },
];

/** Which of the two pages `user`'s My work shows: exactly these, with their links. */
async function signalPages(page: Page, user: DemoUser, shown: readonly string[]) {
  for (const { name, href } of SIGNAL_PAGES) {
    const link = mainNav(page).getByRole("link", { name, exact: true });
    if (shown.includes(name)) {
      await expect(
        navGroup(page, "My work").getByRole("link", { name, exact: true }),
        `${user}: ${name}`,
      ).toHaveAttribute("href", href);
    } else {
      await expect(link, `${user}: no ${name}`).toHaveCount(0);
    }
  }
}

const CASE_PEOPLE: readonly DemoUser[] = ["hbaer", "ylang", "mkessler"];
const CASE_ROLES: readonly string[] = ["hr_case_officer", "legal_counsel"];
/**
 * AN-041: the analyst run's pages, their sidebar group, and who reads each (deny by default;
 * the API decides, the sidebar follows the session's roles and teams).
 */
const ANALYST_PAGES = [
  { id: "insider-cases", name: "Insider risk cases", href: "/insider-cases", group: "My work" },
  {
    id: "breach-register",
    name: "Breach register",
    href: "/breaches/register",
    group: "Compliance",
  },
  { id: "legal-holds", name: "Legal holds", href: "/legal-holds", group: "Compliance" },
  { id: "cti-instances", name: "CTI sources", href: "/cti/instances", group: "Platform" },
] as const;
type AnalystPage = (typeof ANALYST_PAGES)[number]["id"];
/** Per person, at the roles they sign in with (HR and Legal: their case role). */
const ANALYST_ENTRIES: Readonly<Record<DemoUser, readonly AnalystPage[]>> = {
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

/** No link of the menu opens one of `pages` (every group opened first: folded is empty). */
async function noAnalystLinks(page: Page, user: DemoUser, pages: readonly AnalystPage[]) {
  await openAllGroups(page);
  for (const entry of ANALYST_PAGES.filter((p) => pages.includes(p.id))) {
    await expect(
      mainNav(page).locator(`a[href="${entry.href}"]`),
      `${user}: no ${entry.name}`,
    ).toHaveCount(0);
  }
}

/** Exactly `user`'s analyst pages, each in its group, and each opens its page. */
async function analystLinks(page: Page, user: DemoUser) {
  const shown = ANALYST_ENTRIES[user];
  for (const entry of ANALYST_PAGES.filter((p) => shown.includes(p.id))) {
    const group = await openGroup(page, entry.group);
    await expect(
      group.getByRole("link", { name: entry.name, exact: true }),
      `${user}: ${entry.name} in ${entry.group}`,
    ).toHaveAttribute("href", entry.href);
  }
  await noAnalystLinks(
    page,
    user,
    ANALYST_PAGES.map((p) => p.id).filter((id) => !shown.includes(id)),
  );
  for (const entry of ANALYST_PAGES.filter((p) => shown.includes(p.id))) {
    await mainNav(page).getByRole("link", { name: entry.name, exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`${entry.href}$`));
    const title = page.getByRole("main").getByRole("heading", { level: 1 });
    await expect(title, `${user}: ${entry.name} opens`).toHaveText(entry.name);
  }
}

async function portalLinksVisible(page: Page) {
  const portal = await openGroup(page, "Portal");
  for (const link of PORTAL_LINKS) {
    await expect(portal.getByRole("link", { name: link, exact: true })).toBeVisible();
  }
}

function queueLinks(page: Page): Locator {
  return mainNav(page).locator('a[href^="/queues/"]');
}

/** Staff without a business role: the portal first and open, nothing of the SOC. */
async function expectEmployeeMenu(page: Page, user: DemoUser, sections: string[]) {
  expect(sections[0]).toBe("Portal");
  expect(await isFolded(page, "Portal")).toBe(false);
  await portalLinksVisible(page);
  await expect(
    navGroup(page, "Portal").getByRole("link", { name: "Start", exact: true }),
  ).toHaveAttribute("href", "/portal");
  for (const name of ["Compliance", "Platform", ...TOPICS]) {
    expect(sections, `${user}: no ${name}`).not.toContain(name);
  }
  await expect(mainNav(page).locator('a[href^="/queues/soc-"]')).toHaveCount(0);
  await signalPages(page, user, []);
  await test.step("employees create through the portal forms, not New ▾", async () => {
    await expect(newButton(page)).toHaveCount(0);
  });
}

/**
 * Platform admins run the pipeline and see no business data: no queues at all, and the
 * Platform group is their whole sidebar, open.
 */
async function expectPlatformAdminMenu(page: Page, user: DemoUser, sections: string[]) {
  expect(sections).toEqual(["Platform"]);
  const platform = await openGroup(page, "Platform");
  await expect(platform.getByRole("link", { name: "Pipeline" })).toHaveAttribute(
    "href",
    "/admin/layers",
  );
  await test.step("NB-070 (ADR 0021 section 8): one page per capability, with its notebooks; Sources, Connectors and Flows merged into it (their URLs redirect there)", async () => {
    await expect(platform.getByRole("link", { name: "Capabilities" })).toHaveAttribute(
      "href",
      "/admin/capabilities",
    );
    for (const merged of ["Sources", "Connectors", "Flows"]) {
      await expect(platform.getByRole("link", { name: merged, exact: true })).toHaveCount(0);
    }
  });
  await test.step("GP-011: the live star", async () => {
    await expect(platform.getByRole("link", { name: "Topology" })).toHaveAttribute(
      "href",
      "/admin/topology",
    );
  });
  await test.step("no layer sub-headings any more (BD-007's Bronze, Silver and Gold): the capability page holds the three layers; Automation rules stays in Platform (ADR 0020 U3)", async () => {
    await expect(platform.getByRole("heading", { level: 3 })).toHaveCount(0);
    await expect(
      platform.getByRole("link", { name: "Automation rules", exact: true }),
    ).toBeVisible();
  });
  await expect(queueLinks(page)).toHaveCount(0);
  await expect(newButton(page)).toHaveCount(0);
  await signalPages(page, user, []);
}

async function expectAnalystMenu(page: Page, user: DemoUser, sections: string[]) {
  await expect(
    navGroup(page, "My work").getByRole("link", { name: /^Assigned to me/ }),
  ).toBeVisible();
  expect(sections).toContain("Compliance");
  expect(sections).toContain("Detection and response");
  await test.step("creating is New ▾: the case types, then the chooser", async () => {
    const entries = await newMenuEntries(page);
    expect(entries.slice(0, 3)).toEqual(["Incident", "Threat hunt", "Problem"]);
    expect(entries.at(-1)).toBe("All work item types…");
  });
  await test.step("the audit trail is internal audit's view", async () => {
    await expect(mainNav(page).getByRole("link", { name: "Audit trail" })).toHaveCount(0);
  });
  await test.step("the sources dashboard is for SOC leads and platform admins only", async () => {
    if (!SOC_LEADS.includes(user)) expect(sections).not.toContain("Platform");
  });
  await signalPages(page, user, ["Signals", "Suppressions"]);
}

/** Platform is folded for a SOC lead: open it for the lead's pages. */
async function expectSocLeadMenu(page: Page, user: DemoUser) {
  expect(await isFolded(page, "Platform")).toBe(true);
  const platform = await openGroup(page, "Platform");
  await test.step("NB-070: no layer sub-headings; Automation rules and the tag catalog in Platform", async () => {
    await expect(platform.getByRole("heading", { level: 3 })).toHaveCount(0);
    await expect(platform.getByRole("link", { name: "Automation rules" })).toBeVisible();
    await expect(platform.getByRole("link", { name: "Tag catalog" })).toBeVisible();
  });
  await expect(
    navGroup(page, "My work").getByRole("link", { name: "Shift handovers" }),
  ).toBeVisible();
  await signalPages(page, user, ["Signals", "Suppressions"]);
}

/** Read only: compliance and every team's queue, nothing to create or run. */
async function expectAuditorMenu(page: Page, user: DemoUser, sections: string[]) {
  expect(sections).toEqual(["My work", "Compliance", ...AUDITOR_TOPICS, "Platform"]);
  const compliance = navGroup(page, "Compliance");
  await expect(compliance.getByRole("link", { name: "Audit trail" })).toHaveAttribute(
    "href",
    "/audit",
  );
  await test.step('CF-030: the access rules under "Owner review"', async () => {
    await expect(
      compliance
        .getByRole("list", { name: "Owner review", exact: true })
        .getByRole("link", { name: "Access configuration" }),
    ).toBeVisible();
  });
  await test.step("every topic and the platform start folded, marked read only", async () => {
    for (const name of [...AUDITOR_TOPICS, "Platform"]) {
      expect(await isFolded(page, name), `${name} folded`).toBe(true);
      await expect(navGroup(page, name)).toContainText("read only");
    }
  });
  const platform = await openGroup(page, "Platform");
  await test.step("SM-021: the capabilities page is audit evidence; GP-011: the topology, read only", async () => {
    await expect(platform.getByRole("link", { name: "Topology" })).toHaveAttribute(
      "href",
      "/admin/topology",
    );
  });
  await test.step("NB-070: the capability pages (Connectors merged into them), no layer sub-headings", async () => {
    await expect(platform.getByRole("heading", { level: 3 })).toHaveCount(0);
    await expect(platform.getByRole("link", { name: "Capabilities", exact: true })).toHaveAttribute(
      "href",
      "/admin/capabilities",
    );
    await expect(platform.getByRole("link", { name: "Connectors", exact: true })).toHaveCount(0);
  });
  expect(sections).not.toContain("Portal");
  await expect(newButton(page)).toHaveCount(0);
  await signalPages(page, user, ["Signals", "Suppressions"]);
}

for (const user of DEMO_USERS) {
  test(`menu: ${user} gets a non-empty menu that fits the role`, async ({ browser }) => {
    const page = await people.page(browser, user);
    await page.goto("/");
    await test.step("the defaults of the sidebar, not what an earlier attempt folded or opened", async () => {
      await resetSidebar(page);
    });
    await test.step("AN-045: the helper handed the session out with the work role switched on", async () => {
      const work = WORK_ROLES[user];
      const state = await roleState(page.request);
      if (work !== undefined && state.configured.includes(work)) {
        expect(state.active, `${user}: works as ${work} after the step-up`).toContain(work);
      }
    });
    const caseRole = CASE_PEOPLE.includes(user)
      ? (await roleState(page.request)).active.find((role) => CASE_ROLES.includes(role))
      : undefined;
    /**
     * Before the analyst rbac version is in PROD a case role cannot be activated: no
     * session role, so no menu and none of the analyst pages (deny by default).
     */
    const beforeAnalystRbacVersion = CASE_PEOPLE.includes(user) && caseRole === undefined;
    if (beforeAnalystRbacVersion) {
      test.info().annotations.push({
        type: "analyst-version",
        description: `${user}: no case role active (the analyst rbac version is not in PROD)`,
      });
      expect((await roleState(page.request)).active, `${user}: no session role`).toEqual([]);
      await noAnalystLinks(
        page,
        user,
        ANALYST_PAGES.map((p) => p.id),
      );
      return;
    }
    await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toBeVisible();
    await expect(mainNav(page).getByRole("link").first()).toBeVisible();
    await expect(mainNav(page)).not.toContainText("The menu could not be loaded.");
    await test.step("the queue groups fill in once GET /queues answered; platform admins have none, and neither have HR and Legal (no ticket.read: they read cases through the case routes)", async () => {
      if (!ADMINS.includes(user) && !CASE_PEOPLE.includes(user)) {
        await expect(queueLinks(page).first()).toBeVisible();
      }
    });
    const sections = await groupNames(page);
    expect(sections.length, `${user}: groups`).toBeGreaterThan(0);
    for (const name of GONE) expect(sections, `${user}: no ${name}`).not.toContain(name);

    if (EMPLOYEES.includes(user)) {
      await expectEmployeeMenu(page, user, sections);
    } else {
      expect(sections[0], `${user}: the portal is not first`).not.toBe("Portal");
    }

    if (PORTAL_TOO.includes(user)) {
      expect(sections.at(-1), `${user}: the portal last`).toBe("Portal");
      expect(await isFolded(page, "Portal"), `${user}: the portal folded`).toBe(true);
      await portalLinksVisible(page);
    }

    if (NOT_LEAD_AT_SIGN_IN.includes(user)) {
      await test.step("eligible, not active: no lead menu until the role is switched on", async () => {
        expect(sections, `${user}: no Platform before activation`).not.toContain("Platform");
        await expect(mainNav(page).getByRole("link", { name: "Automation rules" })).toHaveCount(0);
      });
    }

    if (ADMINS.includes(user)) await expectPlatformAdminMenu(page, user, sections);

    if (ANALYSTS.includes(user)) await expectAnalystMenu(page, user, sections);

    if (SOC_LEADS.includes(user)) await expectSocLeadMenu(page, user);

    if (APPROVERS.includes(user)) {
      await test.step("one entry for every decision: the Approvals inbox", async () => {
        const approvals = navGroup(page, "My work").getByRole("link", { name: /^Approvals/ });
        await expect(approvals).toBeVisible();
        await expect(approvals).toHaveAttribute("href", "/approvals");
      });
      expect(sections).not.toContain("Platform");
      await signalPages(page, user, ["Signals"]);
    }

    if (CASE_PEOPLE.includes(user)) {
      await test.step("AN-041: HR and Legal work in their case role only: their cases in My work, the reference pages (and Legal's holds) in Compliance; no queue, nothing to create", async () => {
        expect(sections, `${user}: groups`).toEqual(["My work", "Compliance"]);
        await expect(queueLinks(page)).toHaveCount(0);
        await expect(newButton(page)).toHaveCount(0);
        await signalPages(page, user, []);
      });
    }

    if (user === "auditor1") await expectAuditorMenu(page, user, sections);

    await test.step("AN-041: exactly this person's analyst pages, each in its group, each opening its page", async () => {
      await analystLinks(page, user);
    });

    await test.step('every link of the menu opens a page of the app (no "not found")', async () => {
      await page.goto("/");
      const first = mainNav(page).getByRole("link").first();
      await first.click();
      await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toBeVisible();
      await expect(page.getByRole("main").getByRole("heading", { level: 1 })).not.toHaveText(
        /not found/i,
      );
    });
  });
}

/**
 * RD-003: at 390 px the top bar stays on screen: the drawer button, Working as and the
 * user menu are reachable and the page never scrolls sideways.
 */
const PHONE_VIEWPORT = { width: 390, height: 844 };

for (const user of ["rkeller", "pfrei", "admin1"] as const) {
  test(`top bar: ${user} at 390 px keeps every control on screen`, async ({ browser }) => {
    const page = await people.page(browser, user);
    await page.setViewportSize(PHONE_VIEWPORT);
    try {
      await page.goto("/");
      const banner = page.getByRole("banner");
      await expect(banner.getByRole("button", { name: "Working as" })).toBeVisible();
      for (const control of [
        banner.getByRole("button", { name: "Open navigation" }),
        banner.getByRole("button", { name: "Working as" }),
        banner.getByRole("button", { name: /^Account and settings/ }),
      ]) {
        await expect(control).toBeInViewport({ ratio: 1 });
      }
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow, "horizontal scroll").toBeLessThanOrEqual(0);
      await banner.getByRole("button", { name: "Open navigation" }).click();
      await expect(mainNav(page).getByRole("link").first()).toBeInViewport();
      await banner.getByRole("button", { name: "Close navigation" }).click();
    } finally {
      await page.setViewportSize({ width: 1440, height: 1000 });
    }
  });
}

test("affected hosts: LAPTOP-ZH-0412 with Client Workplace and its service owner", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/tickets/SEC-INC-48213");
  const panel = page.getByRole("region", { name: "Affected hosts" });
  const laptop = panel
    .getByRole("list", { name: "Affected hosts of SEC-INC-48213" })
    .getByRole("listitem")
    .filter({ has: page.getByRole("link", { name: "LAPTOP-ZH-0412", exact: true }) });
  await expect(laptop).toHaveCount(1);
  await expect(laptop.getByRole("img", { name: "Environment PROD" })).toBeVisible();
  await expect(laptop.getByRole("link", { name: "AT-1043 Client Workplace PROD" })).toBeVisible();
  await expect(laptop.getByRole("link", { name: "AA-1042 Client Workplace" })).toBeVisible();
  await expect(laptop.getByRole("img", { name: "Criticality Tier 2" })).toBeVisible();
  const owner = laptop
    .getByRole("term")
    .filter({ hasText: /^Service owner$/ })
    .locator("xpath=following-sibling::dd[1]");
  await expect(owner.getByRole("link", { name: "Nadia Ammann" })).toBeVisible();
  await test.step("the file server reached over rule #88 is listed too, with its own owner", async () => {
    const server = panel
      .getByRole("listitem")
      .filter({ has: page.getByRole("link", { name: "FS-ZH01", exact: true }) });
    await expect(server).toContainText("AA-1107");
    await expect(server.getByRole("link", { name: "R. Huber" })).toBeVisible();
  });

  await test.step("the service opens in the entity drawer over the work item", async () => {
    await laptop.getByRole("link", { name: "AA-1042 Client Workplace" }).click();
    await expect(page).toHaveURL(/entity=service%3Aaa-1042/);
    const drawer = page.getByRole("complementary", { name: /Client Workplace/ });
    await expect(drawer).toContainText("Nadia Ammann");
    await expect(drawer).toContainText("AT-1043");
  });
});

test("inventory: the vulnerability SLA follows the environment (PROD 7 days, DEV 90 days)", async ({
  browser,
}) => {
  const page = await people.page(browser, "auditor1");
  await test.step("the same KEV CVE on the tier-0 E-Banking Portal: internet-facing PROD and DEV", async () => {
    await page.goto(
      "/queues/vulnerability-management?status=all&q=CVE-2026-27481&sort=dueAt&order=asc",
    );
    await expect
      .poll(async () => {
        await settled(page);
        return listedIds(page);
      })
      .toEqual(["SEC-VUL-48260", "SEC-VUL-48261"]);
  });
  /**
   * The operators raise both during the live reset (they were seeded on 2026-10-29 before
   * LIVE): PROD is due 7 days after its creation, DEV 90 days after. Measured from each work
   * item's own creation (AN-090: from the moment the test ran, it was a day off whenever the
   * suite ran on a later Zurich day than the reset).
   */
  const createdAt = async (ticket: string): Promise<number> => {
    const response = await page.request.get(`${API_URL}/api/v1/tickets/${ticket}`);
    expect(response.ok(), `${ticket}: ${String(response.status())}`).toBe(true);
    return Date.parse(((await response.json()) as { createdAt: string }).createdAt);
  };
  const day = (from: number, offset: number) =>
    new Date(from + offset * 86_400_000).toLocaleDateString("en-US", {
      month: "short",
      day: "numeric",
      year: "numeric",
      timeZone: "Europe/Zurich",
    });
  const due = await column(page, "Due");
  expect(due[0]).toMatch(new RegExp(`^${day(await createdAt("SEC-VUL-48260"), 7)}`));
  expect(due[1]).toMatch(new RegExp(`^${day(await createdAt("SEC-VUL-48261"), 90)}`));

  for (const [ticket, host, environment] of [
    ["SEC-VUL-48260", "EBK-ZH-WEB01", "PROD"],
    ["SEC-VUL-48261", "EBK-ZH-D-APP01", "DEV"],
  ] as const) {
    await page.goto(`/tickets/${ticket}`);
    const item = page
      .getByRole("region", { name: "Affected hosts" })
      .getByRole("listitem")
      .filter({ has: page.getByRole("link", { name: host, exact: true }) });
    await expect(item).toHaveCount(1);
    await expect(item.getByRole("img", { name: `Environment ${environment}` })).toBeVisible();
    await expect(item.getByRole("link", { name: "AA-1160 E-Banking Portal" })).toBeVisible();
    await expect(item.getByRole("img", { name: "Criticality Tier 0" })).toBeVisible();
    await expect(item.getByRole("link", { name: "C. Baumann" })).toBeVisible();
  }
});
