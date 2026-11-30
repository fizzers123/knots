import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { assertSafeShortcut, ShortcutRegistryError } from "../shell/shortcuts";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { PENDING_KEY, resetPendingOnLoad } from "./pending";
import { HOUR, MSTEINER, PFREI, RKELLER, SBRUNNER, serveRoles } from "./test/fixtures";

/**
 * The role switcher, the activation dialog, the step-up round trip, conflicts, the
 * countdown and expiry, the environment banner and "My role activations" (LV-041),
 * in the real shell against a small stateful role API.
 */
function freshStepUp() {
  return new Date(Date.now() - 30_000).toISOString();
}

function switcher() {
  return screen.getByRole("button", { name: "Working as" });
}

/** The lead's pages come in the Platform group, folded by default (RD-003). */
async function unfoldPlatformGroup(user: Awaited<ReturnType<typeof renderApp>>["user"]) {
  await user.click(await within(nav()).findByRole("button", { name: "Platform" }));
}

async function openPanel(user: Awaited<ReturnType<typeof renderApp>>["user"]) {
  await user.click(await screen.findByRole("button", { name: "Working as" }));
  return screen.getByRole("group", { name: "Your roles" });
}

function nav() {
  return screen.getByRole("navigation", { name: "Main navigation" });
}

let queueCalls = 0;
beforeEach(() => {
  window.sessionStorage.clear();
  resetPendingOnLoad();
  queueCalls = 0;
  server.events.on("request:start", ({ request }) => {
    if (new URL(request.url).pathname === "/api/v1/queues") queueCalls += 1;
  });
});
afterEach(() => {
  server.events.removeAllListeners("request:start");
  window.sessionStorage.clear();
});

describe("top bar: working as", () => {
  it("shows the role and the time left, and the panel lists active and eligible roles", async () => {
    serveRoles(PFREI);
    const { user } = await renderApp("/");
    const button = await screen.findByRole("button", { name: "Working as" });
    await waitFor(() => expect(button.textContent).toContain("SOC L2"));
    expect(button.textContent).toMatch(/Working as: SOC L2 · 6 h left/);
    expect(button.getAttribute("aria-expanded")).toBe("false");
    const description = document.getElementById(button.getAttribute("aria-describedby") ?? "");
    expect(description?.textContent).toBe("SOC L2, 6 h left. Opens your roles to switch.");

    const panel = await openPanel(user);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(within(panel).getByRole("button", { name: "Deactivate SOC L2" })).toBeTruthy();
    expect(within(panel).getByRole("button", { name: "Activate Incident responder" })).toBeTruthy();
    expect(within(panel).getByRole("button", { name: "Activate SOC lead" })).toBeTruthy();
    expect(within(panel).getAllByText("Needs a fresh sign-in with MFA.")).toHaveLength(2);
    expect(within(panel).getByRole("link", { name: "My role activations" })).toBeTruthy();

    await user.keyboard("{Escape}");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(button);
  });

  it("shows the portal role as always on, without Deactivate", async () => {
    serveRoles(RKELLER);
    const { user } = await renderApp("/");
    const panel = await openPanel(user);
    const employee = within(panel).getByText("Employee").closest("li");
    expect(employee?.textContent).toContain("Always on");
    expect(within(panel).queryByRole("button", { name: "Deactivate Employee" })).toBeNull();
  });
});

describe("a session without an active role (AN-045)", () => {
  it("says Activate a role to work and offers the person's step-up role", async () => {
    const api = serveRoles({ ...SBRUNNER, stepUpAt: freshStepUp() });
    const { user } = await renderApp("/");
    const button = await screen.findByRole("button", { name: "Working as" });
    await waitFor(() => expect(button.textContent).toContain("Activate a role to work"));
    expect(button.textContent).not.toContain("Working as:");
    expect(button.textContent).not.toContain("no role");
    const description = document.getElementById(button.getAttribute("aria-describedby") ?? "");
    expect(description?.textContent).toBe("Activate a role to work. Opens your roles to switch.");

    const panel = await openPanel(user);
    expect(
      within(panel).getByText(
        "No role is active: you see at most what an employee sees. Activate one of your roles to work.",
      ),
    ).toBeTruthy();
    expect(within(panel).getByText("Needs a fresh sign-in with MFA.")).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Activate Approver" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Owner approval of the response content",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    await waitFor(() => expect(switcher().textContent).toMatch(/Working as: Approver/));
    expect(switcher().textContent).not.toContain("Activate a role to work");
    expect(api.activations).toEqual([expect.objectContaining({ role: "approver" })]);
  });

  it("names no prompt when a business role is active or nothing can be switched on", async () => {
    serveRoles({ ...SBRUNNER, active: { approver: 6 } });
    await renderApp("/");
    await waitFor(() => expect(switcher().textContent).toMatch(/Working as: Approver/));
    expect(switcher().textContent).not.toContain("Activate a role to work");
  });
});

describe("activation", () => {
  it("activates a role without step-up and refreshes the menu and the queues without a reload", async () => {
    const api = serveRoles(RKELLER);
    const { user } = await renderApp("/");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate SOC L1" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(within(dialog).getByRole("combobox", { name: "Role" })).toHaveProperty(
      "value",
      "analyst_l1",
    );
    const before = queueCalls;
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Cover the L1 queue during the morning shift",
    );
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "For how long" }), "120");
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(api.activations).toEqual([
      {
        role: "analyst_l1",
        durationMinutes: 120,
        justification: "Cover the L1 queue during the morning shift",
      },
    ]);
    await waitFor(() => expect(switcher().textContent).toContain("+1"));
    expect(document.activeElement).toBe(switcher());
    await waitFor(() => expect(queueCalls).toBeGreaterThan(before));
    expect(screen.getByText("You now also work as SOC L1.").getAttribute("role")).toBe("status");
  });

  it("asks for a justification and a well-formed work item before sending", async () => {
    const api = serveRoles(RKELLER);
    const { user } = await renderApp("/");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate SOC L1" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(within(dialog).getByRole("textbox", { name: "Work item (optional)" }), "48213");
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    expect(within(dialog).getByText("Write at least 3 characters.")).toBeTruthy();
    expect(within(dialog).getByText("Use a work item number such as SEC-INC-1234.")).toBeTruthy();
    const field = within(dialog).getByRole("textbox", { name: "Justification" });
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(api.activations).toEqual([]);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("names the work item when one is given", async () => {
    const api = serveRoles({ ...PFREI, stepUpAt: freshStepUp() });
    const { user } = await renderApp("/");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate Incident responder" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Contain the CFO fraud",
    );
    await user.type(
      within(dialog).getByRole("textbox", { name: "Work item (optional)" }),
      "sec-inc-48252",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    await waitFor(() => expect(api.activations).toHaveLength(1));
    expect(api.activations[0]).toEqual({
      role: "incident_responder",
      durationMinutes: 480,
      justification: "Contain the CFO fraud",
      ticketId: "SEC-INC-48252",
    });
  });

  it("shows the SOC lead menu as soon as the role is active", async () => {
    serveRoles({ ...PFREI, stepUpAt: freshStepUp() });
    const { user } = await renderApp("/");
    await within(await screen.findByRole("navigation", { name: "Main navigation" })).findByRole(
      "link",
      { name: /^Approvals/ },
    );
    expect(within(nav()).queryByRole("link", { name: "Automation rules" })).toBeNull();
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate SOC lead" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Lead the late shift",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    await unfoldPlatformGroup(user);
    expect(await within(nav()).findByRole("link", { name: "Automation rules" })).toBeTruthy();
    expect(within(nav()).getByRole("link", { name: "Tag catalog" })).toBeTruthy();
    expect(switcher().textContent).toMatch(/SOC lead \+1/);
  });

  it("explains a refusal with the roles the API names", async () => {
    serveRoles(
      { ...PFREI, stepUpAt: freshStepUp() },
      {
        refuse: {
          status: 409,
          body: {
            code: "conflict",
            message: "x",
            details: { reason: "role_conflict", conflictsWith: ["analyst_l2"] },
          },
        },
      },
    );
    const { user } = await renderApp("/");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate SOC lead" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Lead the shift",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toBe(
      "SOC lead cannot be active together with SOC L2, which is active in one of your sessions. End it there first.",
    );
  });

  it("refuses client data in the justification with the API's reason", async () => {
    serveRoles(RKELLER, {
      refuse: {
        status: 422,
        body: {
          code: "validation_failed",
          message: "x",
          details: { reason: "possible_client_data" },
        },
      },
    });
    const { user } = await renderApp("/");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate SOC L1" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Client CH93 0000",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    expect((await within(dialog).findByRole("alert")).textContent).toMatch(/client data/);
  });
});

describe("step-up", () => {
  it("goes to the step-up first when it is known to be needed, keeping what was entered until Cancel", async () => {
    const api = serveRoles(PFREI);
    const { user } = await renderApp("/");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate SOC lead" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    expect(within(dialog).getByText(/SOC lead needs a fresh sign-in with MFA/)).toBeTruthy();
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Story SEC-INC-48252: lead the case",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    const link = within(dialog).getByRole("link", { name: "Confirm sign-in" });
    expect(link.getAttribute("href")).toBe("/api/v1/auth/step-up?returnTo=%2F");
    expect(document.activeElement).toBe(link);
    expect(api.activations).toEqual([]);
    const kept = JSON.parse(window.sessionStorage.getItem(PENDING_KEY) ?? "{}") as Record<
      string,
      unknown
    >;
    expect(kept).toMatchObject({
      role: "soc_lead",
      durationMinutes: 480,
      justification: "Story SEC-INC-48252: lead the case",
    });
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(window.sessionStorage.getItem(PENDING_KEY)).toBeNull();
  });

  it("follows the API when it asks for a step-up the session did not expect", async () => {
    const api = serveRoles({ ...PFREI, stepUpAt: freshStepUp() }, { stepUpFirst: false });
    server.use(
      http.post(apiUrl("/me/roles"), () =>
        HttpResponse.json(
          {
            code: "step_up_required",
            message: "x",
            details: {
              reason: "step_up_required",
              stepUpUrl: "/api/v1/auth/step-up",
              maxAgeSeconds: 300,
            },
          },
          { status: 401 },
        ),
      ),
    );
    const { user } = await renderApp("/shift-handovers");
    await openPanel(user);
    await user.click(screen.getByRole("button", { name: "Activate Incident responder" }));
    const dialog = screen.getByRole("dialog", { name: "Activate a role" });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Cover the IR shift",
    );
    await user.click(within(dialog).getByRole("button", { name: "Activate" }));
    const link = await within(dialog).findByRole("link", { name: "Confirm sign-in" });
    expect(link.getAttribute("href")).toBe("/api/v1/auth/step-up?returnTo=%2Fshift-handovers");
    expect(window.sessionStorage.getItem(PENDING_KEY)).toContain("incident_responder");
    expect(api.activations).toEqual([]);
  });

  it("back from the step-up, retries once with what was entered", async () => {
    const api = serveRoles({ ...PFREI, stepUpAt: freshStepUp() });
    window.sessionStorage.setItem(
      PENDING_KEY,
      JSON.stringify({
        role: "soc_lead",
        durationMinutes: 240,
        justification: "Story SEC-INC-48252: lead the case",
        savedAt: Date.now() - 20_000,
      }),
    );
    await renderApp("/");
    await waitFor(() => expect(api.activations).toHaveLength(1));
    expect(api.activations[0]).toEqual({
      role: "soc_lead",
      durationMinutes: 240,
      justification: "Story SEC-INC-48252: lead the case",
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(window.sessionStorage.getItem(PENDING_KEY)).toBeNull();
    await waitFor(() => expect(switcher().textContent).toMatch(/SOC lead \+1 · 4 h left/));
  });

  it("does not loop: a pending activation that still needs a step-up shows the link again", async () => {
    const api = serveRoles(PFREI);
    window.sessionStorage.setItem(
      PENDING_KEY,
      JSON.stringify({
        role: "soc_lead",
        durationMinutes: 480,
        justification: "Lead the case",
        savedAt: Date.now() - 20_000,
      }),
    );
    await renderApp("/");
    const dialog = await screen.findByRole("dialog", { name: "Activate a role" });
    /**
     * The dialog renders with the session; the resume runs in its mount effect, which React
     * may flush after the render that findByRole saw (BD-003): wait for the link.
     */
    const stepUpLinkAfterResume = await within(dialog).findByRole("link", {
      name: "Confirm sign-in",
    });
    expect(stepUpLinkAfterResume).toBeTruthy();
    expect(api.activations).toEqual([]);
  });
});

describe("deactivation and conflicts", () => {
  it("hints the conflict, then deactivating the approver frees the auditor", async () => {
    const api = serveRoles(MSTEINER);
    const { user } = await renderApp("/");
    let panel = await openPanel(user);
    const activateAuditor = within(panel).getByRole("button", { name: "Activate Auditor" });
    expect(activateAuditor).toHaveProperty("disabled", true);
    const hint = document.getElementById(activateAuditor.getAttribute("aria-describedby") ?? "");
    expect(hint?.textContent).toBe("Auditor works alone. Deactivate Approver first.");

    await user.click(within(panel).getByRole("button", { name: "Deactivate Approver" }));
    await waitFor(() => expect(api.deactivations).toEqual(["approver"]));
    panel = screen.getByRole("group", { name: "Your roles" });
    await waitFor(() =>
      expect(within(panel).getByRole("button", { name: "Activate Auditor" })).toHaveProperty(
        "disabled",
        false,
      ),
    );
    expect(within(panel).getByRole("button", { name: "Activate Approver" })).toBeTruthy();
    /** AN-045: no business role active, two to switch on (before: "no role"). */
    const promptWithoutBusinessRole = "Activate a role to work";
    expect(switcher().textContent).toContain(promptWithoutBusinessRole);
  });
});

describe("expiry", () => {
  it("counts down and drops the role at its end, with a notice and a fresh menu", async () => {
    const shortBox = { ...PFREI, active: { analyst_l2: 6, soc_lead: 1.5 / 3600 } };
    const api = serveRoles(shortBox);
    const { user } = await renderApp("/");
    await unfoldPlatformGroup(user);
    expect(await within(nav()).findByRole("link", { name: "Automation rules" })).toBeTruthy();
    await waitFor(() => expect(switcher().textContent).toContain("under 1 min left"));
    const calls = api.meCalls();
    /** The server drops it when the time box passes; the UI asks again at that moment. */
    const afterTheTimeBox = PFREI;
    api.set(afterTheTimeBox);
    const notices = await screen.findAllByText(
      "SOC lead ended: the time box ran out.",
      {},
      { timeout: 6000 },
    );
    const liveRegionThenVisibleNotice = ["status", null];
    expect(notices.map((n) => n.getAttribute("role"))).toEqual(liveRegionThenVisibleNotice);
    expect(api.meCalls()).toBeGreaterThan(calls);
    await waitFor(() =>
      expect(within(nav()).queryByRole("link", { name: "Automation rules" })).toBeNull(),
    );
    expect(switcher().textContent).toMatch(/SOC L2 · 6 h left/);
  }, 15_000);
});

describe("environment banner", () => {
  it("says DEMO, and Demo: no MFA only for a password-only sign-in", async () => {
    serveRoles(PFREI);
    await renderApp("/");
    const banner = await screen.findByRole("note", { name: "Environment" });
    expect(banner.textContent).toBe("DEMO");
  });

  it("adds Demo: no MFA when the API says the stack accepts a password alone", async () => {
    serveRoles({ ...MSTEINER, demoPasswordOnly: true });
    await renderApp("/");
    const banner = await screen.findByRole("note", { name: "Environment" });
    await waitFor(() => expect(banner.textContent).toBe("DEMODemo: no MFA"));
  });
});

describe("my role activations", () => {
  const rows = (userId: string) => ({
    items: [
      {
        id: "8e2a4c6b-1d3f-4a5b-8c7d-9e0f1a2b3c4d",
        userId,
        role: "soc_lead",
        reason: "requested",
        sessionId: "5b9d1f3a-2c4e-4d6f-8a0b-1c3e5a7b9d2f",
        startedAt: new Date(Date.now() - HOUR).toISOString(),
        expiresAt: new Date(Date.now() + HOUR).toISOString(),
        justification: "Lead the late shift",
        ticketId: "SEC-INC-48252",
      },
      {
        id: "3d6f0a2b-7c1e-4f5a-9b8d-2c4e6a8b0d1f",
        userId,
        role: "analyst_l2",
        reason: "default",
        sessionId: "5b9d1f3a-2c4e-4d6f-8a0b-1c3e5a7b9d2f",
        startedAt: new Date(Date.now() - 9 * HOUR).toISOString(),
        expiresAt: new Date(Date.now() - HOUR).toISOString(),
        endedAt: new Date(Date.now() - HOUR).toISOString(),
        endReason: "session_ended",
      },
    ],
    nextCursor: null,
  });

  it("lists the person's own activations with why and how they ended", async () => {
    serveRoles(PFREI);
    server.use(
      http.get(apiUrl("/role-activations"), () => HttpResponse.json(rows("pfrei") as JsonBodyType)),
    );
    await renderApp("/roles/activations");
    const main = screen.getByRole("main");
    expect(
      await within(main).findByRole("heading", { level: 1, name: "My role activations" }),
    ).toBeTruthy();
    const table = await within(main).findByRole("table", {
      name: "Role activations, newest first",
    });
    expect(within(table).queryByRole("columnheader", { name: "Person" })).toBeNull();
    const [, first, second] = within(table).getAllByRole("row");
    expect(first?.textContent).toContain("SOC lead");
    expect(first?.textContent).toContain("Active");
    expect(first?.textContent).toContain("Lead the late shift");
    expect(within(first as HTMLElement).getByRole("link", { name: "SEC-INC-48252" })).toBeTruthy();
    expect(second?.textContent).toContain("Signed out");
    expect(second?.textContent).toContain("Default at sign-in");
  });

  it("shows everyone's to an active auditor, and says the read is audited", async () => {
    serveRoles({ ...MSTEINER, active: { auditor: 8 } });
    server.use(
      http.get(apiUrl("/role-activations"), () => HttpResponse.json(rows("pfrei") as JsonBodyType)),
    );
    await renderApp("/roles/activations");
    const main = screen.getByRole("main");
    expect(
      await within(main).findByRole("heading", { level: 1, name: "Role activations" }),
    ).toBeTruthy();
    expect(within(main).getByText(/the read is recorded in the audit trail/)).toBeTruthy();
    expect(await within(main).findByRole("columnheader", { name: "Person" })).toBeTruthy();
  });

  it("offers a retry when the list cannot be loaded", async () => {
    serveRoles(PFREI);
    server.use(
      http.get(apiUrl("/role-activations"), () => new HttpResponse(null, { status: 503 })),
    );
    await renderApp("/roles/activations");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("could not be loaded");
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeTruthy();
  });
});

describe("no key ever activates a role", () => {
  it("refuses a shortcut that names a role change", () => {
    for (const id of ["activate-role", "role-switch", "elevate"]) {
      expect(() => assertSafeShortcut({ id, keys: ["x"], labelKey: "x", group: "global" })).toThrow(
        ShortcutRegistryError,
      );
    }
  });

  it("typing letters and Enter on the page sends nothing", async () => {
    const api = serveRoles({ ...PFREI, stepUpAt: freshStepUp() });
    const { user } = await renderApp("/");
    await screen.findByRole("button", { name: "Working as" });
    await user.keyboard("asrgi{Enter}");
    expect(api.activations).toEqual([]);
    expect(screen.queryByRole("dialog", { name: "Activate a role" })).toBeNull();
  });
});
