import { expect, test, type BrowserContext, type Locator, type Page } from "@playwright/test";

import { answerKeycloak, login } from "../src/auth";
import { uvRun } from "../src/cli";
import { API_URL, CONTEXT_OPTIONS } from "../src/env";
import { withTimeouts } from "../src/people";
import {
  groupLinks as links,
  groupNames,
  mainNav,
  newButton,
  newMenuEntries,
  openAllGroups,
  subgroups as layerGroups,
} from "../src/nav";
import { activateRole, deactivateRole, roleState } from "../src/roles";
import type { DemoUser } from "../src/users";

test.describe.configure({ mode: "serial", timeout: 240_000 });

function nav(page: Page): Locator {
  return mainNav(page);
}

/** The sidebar groups (RD-003), in order. */
async function sections(page: Page): Promise<string[]> {
  return groupNames(page);
}

/** The queues the menu links, as `/queues/<id>`, sorted (folded groups opened first). */
async function menuQueues(page: Page): Promise<string[]> {
  await openAllGroups(page);
  const hrefs = await nav(page)
    .locator('a[href^="/queues/"]')
    .evaluateAll((all) => all.map((a) => a.getAttribute("href") ?? ""));
  return [...new Set(hrefs)].sort();
}

/** The queues the API lists for this session (the approvals queue is the "Approvals" entry). */
async function apiQueues(context: BrowserContext): Promise<string[]> {
  const response = await context.request.get(`${API_URL}/api/v1/queues`);
  if (response.status() === 403) return [];
  expect(response.ok()).toBe(true);
  const queues = (await response.json()) as { id: string; kind: string }[];
  return queues
    .filter((q) => q.kind !== "approvals")
    .map((q) => `/queues/${q.id}`)
    .sort();
}

/** Whether the API lists the approvals queue for this session (then the menu has "Approvals"). */
async function apiApprovals(context: BrowserContext): Promise<boolean> {
  const response = await context.request.get(`${API_URL}/api/v1/queues`);
  if (!response.ok()) return false;
  return ((await response.json()) as { kind: string }[]).some((q) => q.kind === "approvals");
}

async function expectApprovals(page: Page, context: BrowserContext): Promise<void> {
  await expect(nav(page).getByRole("link", { name: /^Approvals/ })).toHaveCount(
    (await apiApprovals(context)) ? 1 : 0,
  );
}

/** The menu and its queues have settled on what this session's roles allow. */
async function expectMenu(
  page: Page,
  context: BrowserContext,
  expected: { sections: string[]; queues: "api" | "none" },
): Promise<void> {
  await expect.poll(() => sections(page), { timeout: 15_000 }).toEqual(expected.sections);
  if (expected.queues === "none") {
    await expect(nav(page).locator('a[href^="/queues/"]')).toHaveCount(0);
    return;
  }
  const wanted = await apiQueues(context);
  expect(wanted.length).toBeGreaterThan(0);
  await expect.poll(() => menuQueues(page), { timeout: 15_000 }).toEqual(wanted);
}

/**
 * Role activation (LV-040, LV-041): one login switches through its roles in the top bar,
 * and each role sees exactly its menu and its queues, without a reload. Each person signs
 * in fresh here (a new session starts with the default role only, R1) and ends where it
 * started, so the other specs' cached sessions are not touched. AN-045: a role that needs
 * step-up never opens by default: M. Steiner (approver and auditor) signs in with none,
 * the top bar says "Activate a role to work", and approver opens with the step-up.
 */
async function fresh(browser: import("@playwright/test").Browser, user: DemoUser) {
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, user, "/");
  await expect(page.getByRole("button", { name: "Working as" })).toBeVisible();
  return { context, page };
}

/** No reload in between: the page object keeps one document for the whole switch. */
async function markDocument(page: Page): Promise<() => Promise<void>> {
  await page.evaluate(() => {
    (window as unknown as { knotsSameDocument?: boolean }).knotsSameDocument = true;
  });
  return async () => {
    expect(
      await page.evaluate(
        () => (window as unknown as { knotsSameDocument?: boolean }).knotsSameDocument === true,
      ),
      "the page was reloaded",
    ).toBe(true);
  };
}

/**
 * Both work in their own teams only (SOC L2, and for P. Frei also SOC leads and insider risk):
 * every team they see is in "Detection and response" (RD-003, ADR 0020 U3). Creating is the
 * top bar's New ▾, not a sidebar group.
 */
const L2_SECTIONS = ["My work", "Compliance", "Detection and response"];

test("P. Frei: SOC L2, then incident responder, then SOC lead, and back", async ({ browser }) => {
  const { context, page } = await fresh(browser, "pfrei");
  try {
    expect((await roleState(context.request)).active).toEqual(["analyst_l2"]);
    const switcher = page.getByRole("button", { name: "Working as" });
    await expect(switcher).toContainText("Working as: SOC L2");
    await expect(switcher).toContainText(/\d+ h left/);
    await expectMenu(page, context, { sections: L2_SECTIONS, queues: "api" });
    expect(await links(page, "My work")).toContain("Approvals");
    await expect(nav(page).getByRole("link", { name: "Automation rules" })).toHaveCount(0);

    await test.step("open the tag catalog before the switches: a same-document marker survives every switch only if nothing reloads the page", async () => {
      await page.goto("/admin/tags");
      await expect(page.getByText("Read only: the SOC leads keep this catalog.")).toBeVisible();
    });

    const afterStepUp =
      await test.step("incident responder: step-up, same menu as SOC L2 (the same menu actions)", async () => {
        const steppedUp = await activateRole(page, "incident_responder", {
          justification: "e2e 10-roles: P. Frei covers the incident response shift",
          reauthenticate: (p) => answerKeycloak(p, "pfrei"),
        });
        expect(steppedUp).toBe(true);
        /** The step-up went through the identity provider and back: a new document from here. */
        const markedAfterStepUp = await markDocument(page);
        await expect(switcher).toContainText("Working as: Incident responder +1");
        await expectMenu(page, context, { sections: L2_SECTIONS, queues: "api" });
        return markedAfterStepUp;
      });

    await test.step("SOC lead: the step-up is fresh (5 min), so no second sign-in; the lead menu appears and the open catalog page turns editable, both without a reload", async () => {
      expect(
        await activateRole(page, "soc_lead", {
          justification: "e2e 10-roles: P. Frei leads the late shift",
          reauthenticate: (p) => answerKeycloak(p, "pfrei"),
        }),
      ).toBe(false);
      await expect(switcher).toContainText("Working as: SOC lead +2");
      await expectMenu(page, context, {
        sections: [...L2_SECTIONS, "Platform"],
        queues: "api",
      });
      const platformLinks = await links(page, "Platform");
      /**
       * NB-070 (ADR 0021 section 8): Platform reads Capabilities, Pipeline, Topology, Access
       * configuration, Automation rules, Tag catalog; Sources, Connectors and Flows merged
       * into Capabilities, so no layer groups. AN-041: CTI sources for its readers, the SOC
       * leads among them.
       */
      const socLeadPlatformLinks = [
        "Capabilities",
        "Pipeline",
        "Topology",
        "CTI sources",
        "Access configuration",
        "Automation rules",
        "Tag catalog",
      ];
      expect(platformLinks).toEqual(socLeadPlatformLinks);
      expect(await layerGroups(page, "Platform")).toEqual([]);
      await expect(page.getByRole("heading", { name: "New team tag" })).toBeVisible();
      await expect(page.getByText("Read only: the SOC leads keep this catalog.")).toHaveCount(0);
      await afterStepUp();
    });

    await test.step("back to SOC L2: the lead menu and the catalog form go again", async () => {
      await deactivateRole(page, "soc_lead");
      await deactivateRole(page, "incident_responder");
      await expect(switcher).toContainText("Working as: SOC L2");
      await expectMenu(page, context, { sections: L2_SECTIONS, queues: "api" });
      await expect(page.getByText("Read only: the SOC leads keep this catalog.")).toBeVisible();
      await afterStepUp();
    });

    await test.step('"My role activations" lists the two, with their justifications, ended', async () => {
      if ((await switcher.getAttribute("aria-expanded")) !== "true") await switcher.click();
      await page
        .getByRole("group", { name: "Your roles" })
        .getByRole("link", { name: "My role activations" })
        .click();
      const table = page.getByRole("table", { name: "Role activations, newest first" });
      await expect(table).toBeVisible();
      /** Newest first: this run's row (an earlier run of the spec may have left its own). */
      const thisRunsRow = (justification: string) =>
        table.getByRole("row").filter({ hasText: justification }).first();
      await expect(thisRunsRow("P. Frei leads the late shift")).toContainText("Deactivated");
      await expect(thisRunsRow("covers the incident response shift")).toContainText("Deactivated");
    });
  } finally {
    await context.close();
  }
});

test("R. Keller: SOC L2 with the portal, the portal alone, SOC L1, and back", async ({
  browser,
}) => {
  const { context, page } = await fresh(browser, "rkeller");
  try {
    expect((await roleState(context.request)).active.sort()).toEqual(["analyst_l2", "employee"]);
    const switcher = page.getByRole("button", { name: "Working as" });
    await expect(switcher).toContainText("Working as: SOC L2");
    const sameDocument = await markDocument(page);
    await expectMenu(page, context, { sections: [...L2_SECTIONS, "Portal"], queues: "api" });
    const l2Create = await newMenuEntries(page);

    await test.step("only the portal: employees' menu, the portal first, no SOC queue", async () => {
      await deactivateRole(page, "analyst_l2");
      await test.step("AN-045: the portal alone is no work role, so the top bar asks for one (it names the portal only for a person who can switch to nothing else)", async () => {
        await expect(switcher).toContainText("Activate a role to work");
      });
      await test.step("his own requests and the cases that involve him stay; the team queues go", async () => {
        await expectMenu(page, context, { sections: ["Portal", "My work"], queues: "api" });
        await expect(nav(page).locator('a[href^="/queues/soc-"]')).toHaveCount(0);
      });
      await test.step("an employee creates through the portal forms: no New ▾", async () => {
        await expect(newButton(page)).toHaveCount(0);
      });
      await test.step('"Approvals" only for the steps routed to him (the API lists the queue then)', async () => {
        await expectApprovals(page, context);
      });
    });

    await test.step("SOC L1: no step-up; the L1 menu, fewer types to create", async () => {
      expect(
        await activateRole(page, "analyst_l1", {
          justification: "e2e 10-roles: R. Keller covers the L1 queue",
          reauthenticate: (p) => answerKeycloak(p, "rkeller"),
        }),
      ).toBe(false);
      await expect(switcher).toContainText("Working as: SOC L1");
      await expectMenu(page, context, { sections: [...L2_SECTIONS, "Portal"], queues: "api" });
      await expectApprovals(page, context);
      const l1Create = await newMenuEntries(page);
      expect(l1Create.length).toBeLessThan(l2Create.length);
      expect(l2Create).toEqual(expect.arrayContaining(l1Create));
    });

    await test.step("back to SOC L2", async () => {
      await activateRole(page, "analyst_l2", {
        justification: "e2e 10-roles: R. Keller back on the L2 queue",
        reauthenticate: (p) => answerKeycloak(p, "rkeller"),
      });
      await deactivateRole(page, "analyst_l1");
      await expectMenu(page, context, { sections: [...L2_SECTIONS, "Portal"], queues: "api" });
      expect(await newMenuEntries(page)).toEqual(l2Create);
    });
    await sameDocument();
  } finally {
    await context.close();
  }
});

test("M. Steiner: no role at sign-in, approver with the step-up, the auditor works alone", async ({
  browser,
}) => {
  const { context, page } = await fresh(browser, "msteiner");
  try {
    const switcher = page.getByRole("button", { name: "Working as" });
    await test.step("AN-045: both of his roles need step-up, so the session starts with none", async () => {
      await expect(switcher).toContainText("Activate a role to work");
      const signedIn = await roleState(context.request);
      expect({ active: signedIn.active, defaultRole: signedIn.defaultRole }).toEqual({
        active: [],
        defaultRole: null,
      });
      await expectMenu(page, context, { sections: [], queues: "none" });
    });
    await activateRole(page, "approver", {
      justification: "e2e 10-roles: M. Steiner decides the firewall requests",
      reauthenticate: (p) => answerKeycloak(p, "msteiner"),
    });
    await expect(switcher).toContainText("Working as: Approver");
    await expectMenu(page, context, {
      sections: ["My work", "Compliance", "Network and firewall"],
      queues: "api",
    });
    await expect(nav(page).getByRole("link", { name: "Audit trail" })).toHaveCount(0);
    expect(await links(page, "My work")).toContain("Approvals");
    await switcher.click();
    const panel = page.getByRole("group", { name: "Your roles" });
    const activate = panel.getByRole("button", { name: "Activate Auditor" });
    await expect(activate).toBeDisabled();
    await expect(panel).toContainText("Auditor works alone. Deactivate Approver first.");
    await expect(panel.getByRole("button", { name: "Deactivate Approver" })).toBeEnabled();
    await test.step("no key switches a role: typing on the page leaves the panel as it was", async () => {
      await page.keyboard.press("Escape");
      await page.keyboard.type("a");
      expect((await roleState(context.request)).active).toEqual(["approver"]);
    });
  } finally {
    await context.close();
  }
});

interface RoleRecord {
  action: string;
  actorId: string | null;
  details?: { payload?: { role?: string; reason?: string; actorRoles?: string[] } } | null;
}

test("the switches are in the audit chain: one record each, with the roles active then", async () => {
  const read = (): RoleRecord[] => {
    const result = uvRun(["vs-audit", "export", "--format", "jsonl", "--no-checkpoint"]);
    expect(result.status, result.stderr).toBe(0);
    return result.stdout
      .split("\n")
      .filter((line) => line.startsWith("{"))
      .map((line) => JSON.parse(line) as RoleRecord);
  };
  const of = (records: RoleRecord[], action: string, role: string) =>
    records.filter(
      (r) => r.actorId === "pfrei" && r.action === action && r.details?.payload?.role === role,
    );
  /** The audit writer appends from the outbox every 2 s, so the last switch shows within the poll. */
  const socLeadDeactivations = () => of(read(), "role.deactivated", "soc_lead").length;
  await expect.poll(socLeadDeactivations, { timeout: 30_000 }).toBeGreaterThan(0);
  const records = read();
  for (const role of ["incident_responder", "soc_lead"]) {
    const activated = of(records, "role.activated", role);
    expect(activated.length, `pfrei: ${role} activated`).toBeGreaterThan(0);
    for (const record of activated) {
      expect(record.details?.payload?.reason).toBe("requested");
      const rolesActiveBeforeTheSwitch = record.details?.payload?.actorRoles;
      expect(rolesActiveBeforeTheSwitch).toContain("analyst_l2");
    }
    expect(of(records, "role.deactivated", role).length, `pfrei: ${role} ended`).toBeGreaterThan(0);
  }
});
