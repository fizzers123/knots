import { expect, test, type Browser, type Locator, type Page } from "@playwright/test";

import { answerKeycloak, login } from "../src/auth";
import { CONTEXT_OPTIONS } from "../src/env";
import { groupNames, isFolded, mainNav, navGroup, openGroup, resetSidebar } from "../src/nav";
import { cast, withTimeouts } from "../src/people";
import { activateRole, deactivateRole, roleState } from "../src/roles";
import type { DemoUser } from "../src/users";

/**
 * The topic sidebar per demo user (RD-030, docs/history/redesign/REDESIGN_BACKLOG.md section 2, ADR 0020 U3) on the
 * live stack: the groups in order, each group's entries and sub-headings, which groups are
 * folded by default (in brackets below), "read only" for internal audit, and the number of
 * entries in all and in folded groups. P. Frei is shown as SOC lead (activated here and
 * switched off again). Folding: a folded group shows its work item total and no links, the
 * group of the current page opens, and the person's own choice is remembered.
 */
const people = cast();
test.afterAll(() => people.close());

/** FT-092: Signals and Suppressions for the roles that read them. */
const MY_WORK_8 =
  "My work: Assigned to me, Approvals, Involving me, Requested by me, Watching, Shift handovers, Signals, Suppressions";
const COMPLIANCE = "Compliance: NIS2 measures, Reporting deadlines";
const PORTAL =
  "Start, Report a security issue, Request access, Request a firewall rule, My requests";

interface Expected {
  sidebar: string[];
  entries: number;
  folded: number;
}

/**
 * Section 2 of the backlog, word for word ("[Group]" is folded by default), with the
 * Platform rows of NB-070 (docs/history/notebooks/NOTEBOOKS_BACKLOG.md section 8: Sources, Connectors and Flows
 * merged into Capabilities, no layer sub-headings) and FT-092's My work entries Signals
 * (`signal.read`) and Suppressions (`suppression.read`) for the roles that read them, and
 * AN-041's entries of the analyst run's pages for their readers (AN-090).
 */
const SECTION_2: Record<string, Expected> = {
  avogel: {
    sidebar: [
      "My work: Assigned to me, Involving me, Requested by me, Watching, Shift handovers, Signals, Suppressions",
      COMPLIANCE,
      "Detection and response: SOC L1",
    ],
    entries: 10,
    folded: 0,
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
  },
  /** AN-041: Insider risk cases for the owning team, CTI sources for the SOC leads. */
  pfrei: {
    sidebar: [
      `${MY_WORK_8}, Insider risk cases`,
      COMPLIANCE,
      "Detection and response: SOC L2, SOC Leads, Insider Risk",
      "[Platform]: Capabilities, Pipeline, Topology, CTI sources, Access configuration, Automation rules, Tag catalog",
    ],
    entries: 21,
    folded: 7,
  },
  msteiner: {
    sidebar: [
      "My work: Assigned to me, Approvals, Involving me, Requested by me, Watching, Signals",
      `${COMPLIANCE}; Owner review: Access configuration`,
      "Network and firewall: Network Security",
    ],
    entries: 10,
    folded: 0,
  },
  /**
   * AN-041: the breach register and the legal holds for internal audit; the analyst
   * run's teams (HR, Legal, the DPO teams) read only as every other team; CTI sources.
   * AN-063: HR and Legal in their own topic, no longer under Detection and response.
   */
  auditor1: {
    sidebar: [
      "My work: Assigned to me, Involving me, Requested by me, Shift handovers, Signals, Suppressions",
      "Compliance: Audit trail, Breach register, Legal holds, NIS2 measures, Reporting deadlines; Owner review: Access configuration",
      "[Detection and response] (read only): SOC L1, SOC L2, SOC Leads, Insider Risk, Malware Analysis",
      "[Network and firewall] (read only): Network Security",
      "[Identity] (read only): Identity & Access Management, IT Service Desk",
      "[Exposure] (read only): Vulnerability Management",
      "[Data protection] (read only): DPO EU subsidiary, DPO Switzerland",
      "[HR and Legal] (read only): HR Employee Relations, Legal",
      "[Platform] (read only): Capabilities, Pipeline, Topology, CTI sources",
    ],
    entries: 29,
    folded: 17,
  },
  admin1: {
    sidebar: [
      "Platform: Capabilities, Pipeline, Topology, CTI sources, Access configuration, Automation rules",
    ],
    entries: 6,
    folded: 0,
  },
  jmeier: {
    sidebar: [`Portal: ${PORTAL}`, "My work: Approvals, Involving me, Requested by me, Watching"],
    entries: 9,
    folded: 0,
  },
};

/** The text of each link's label (without its count), in DOM order. */
async function labels(links: Locator): Promise<string[]> {
  return links.evaluateAll((all) =>
    all.map((a) => (a.querySelector("span")?.textContent ?? a.textContent ?? "").trim()),
  );
}

interface Seen {
  sidebar: string[];
  entries: number;
  folded: number;
}

/**
 * The sidebar as shown at its defaults, in the notation of section 2. Reads the folded
 * state first, then opens each group to read its entries.
 */
async function describeSidebar(page: Page): Promise<Seen> {
  const names = await groupNames(page);
  const foldedAtStart = new Map<string, boolean>();
  for (const name of names) foldedAtStart.set(name, await isFolded(page, name));
  const sidebar: string[] = [];
  let entries = 0;
  let folded = 0;
  for (const name of names) {
    const group = navGroup(page, name);
    const wasFolded = foldedAtStart.get(name) === true;
    if (wasFolded) {
      await expect(group.getByRole("link"), `${name}: folded, no links`).toHaveCount(0);
    }
    const readOnly = (await group.getByText("read only", { exact: true }).count()) > 0;
    await openGroup(page, name);
    const all = await labels(group.getByRole("link"));
    const parts: string[] = [];
    let inSubgroups = 0;
    const subs: string[] = [];
    for (const heading of await group.getByRole("heading", { level: 3 }).allTextContents()) {
      const sub = await labels(
        group.getByRole("list", { name: heading.trim(), exact: true }).getByRole("link"),
      );
      inSubgroups += sub.length;
      subs.push(`${heading.trim()}: ${sub.join(", ")}`);
    }
    const top = all.slice(0, all.length - inSubgroups);
    if (top.length > 0) parts.push(top.join(", "));
    parts.push(...subs);
    const title = wasFolded ? `[${name}]` : name;
    sidebar.push(`${title}${readOnly ? " (read only)" : ""}: ${parts.join("; ")}`);
    entries += all.length;
    if (wasFolded) folded += all.length;
  }
  return { sidebar, entries, folded };
}

/**
 * The user's sidebar matches section 2. It starts from the defaults, not from what an earlier
 * spec folded or opened in this browser.
 */
async function expectSection2(page: Page, user: string): Promise<void> {
  const expected = SECTION_2[user];
  if (expected === undefined) throw new Error(`no section 2 row for ${user}`);
  await page.goto("/");
  await resetSidebar(page);
  await expect(mainNav(page).getByRole("link").first()).toBeVisible();
  const queueGroupsFillingIn = mainNav(page).getByRole("status");
  await expect(queueGroupsFillingIn).toHaveCount(0);
  const seen = await describeSidebar(page);
  expect(seen.sidebar, `${user}: the groups and entries of section 2`).toEqual(expected.sidebar);
  expect({ entries: seen.entries, folded: seen.folded }, `${user}: entries, folded`).toEqual({
    entries: expected.entries,
    folded: expected.folded,
  });
  await resetSidebar(page);
}

for (const user of ["avogel", "rkeller", "msteiner", "auditor1", "admin1", "jmeier"] as const) {
  test(`sidebar: ${user} sees the groups of section 2, folded as there`, async ({ browser }) => {
    const page = await people.page(browser, user);
    await expectSection2(page, user);
  });
}

/**
 * A session of the user's own: the SOC lead role is switched on in it and off again, so the
 * cached sessions of the other specs keep their default role (LV-040 R1).
 */
async function freshLogin(browser: Browser, user: DemoUser) {
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, user, "/");
  await expect(page.getByRole("button", { name: "Working as" })).toBeVisible();
  return { context, page };
}

test("sidebar: pfrei as SOC lead sees the groups of section 2, Platform folded", async ({
  browser,
}) => {
  test.setTimeout(240_000);
  const { context, page } = await freshLogin(browser, "pfrei");
  try {
    await activateRole(page, "soc_lead", {
      justification: "e2e 14-sidebar: P. Frei leads the shift",
      reauthenticate: (p) => answerKeycloak(p, "pfrei"),
    });
    expect((await roleState(context.request)).active).toContain("soc_lead");
    await expectSection2(page, "pfrei");
    await deactivateRole(page, "soc_lead");
  } finally {
    await context.close();
  }
});

test("sidebar: a folded group shows its total; the group of the current page opens", async ({
  browser,
}) => {
  const page = await people.page(browser, "auditor1");
  await page.goto("/");
  await resetSidebar(page);
  await test.step("folded by default for internal audit, with the number of work items it holds", async () => {
    expect(await isFolded(page, "Detection and response")).toBe(true);
    const toggle = navGroup(page, "Detection and response").getByRole("button", {
      name: "Detection and response",
      exact: true,
    });
    await expect(toggle).toHaveAccessibleDescription(/read only.*\d+ work items? in this group/);
  });
  await test.step("arriving on a page of a folded group opens it and marks the entry as current", async () => {
    await page.goto("/queues/soc-l2");
    expect(await isFolded(page, "Detection and response")).toBe(false);
    await expect(
      navGroup(page, "Detection and response").getByRole("link", { name: /^SOC L2/ }),
    ).toHaveAttribute("aria-current", "page");
  });
  await test.step("the other topics stay folded", async () => {
    expect(await isFolded(page, "Identity")).toBe(true);
  });
  await resetSidebar(page);
});

test("sidebar: the person's own folding is remembered across a reload", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/");
  await resetSidebar(page);
  expect(await isFolded(page, "Compliance")).toBe(false);
  await navGroup(page, "Compliance")
    .getByRole("button", { name: "Compliance", exact: true })
    .click();
  expect(await isFolded(page, "Compliance")).toBe(true);
  await expect(navGroup(page, "Compliance").getByRole("link")).toHaveCount(0);
  await openGroup(page, "Portal");
  await page.reload();
  await expect(mainNav(page).getByRole("link").first()).toBeVisible();
  expect(await isFolded(page, "Compliance"), "Compliance stays folded").toBe(true);
  expect(await isFolded(page, "Portal"), "Portal stays open").toBe(false);
  await test.step("only group ids are kept in the browser (ADR 0020 U3, NFR-07)", async () => {
    const stored = await page.evaluate(() => window.localStorage.getItem("knots.sidebar.groups"));
    expect(stored ?? "").not.toMatch(/SEC-|FW-|ACC-|@/);
  });
  await resetSidebar(page);
  expect(await isFolded(page, "Compliance")).toBe(false);
  expect(await isFolded(page, "Portal")).toBe(true);
});
