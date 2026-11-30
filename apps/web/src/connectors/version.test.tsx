import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import {
  COMPILED,
  CONTENT,
  connectorRequests,
  detail,
  gate,
  JUSTIFICATION,
  SHA,
  SHADOW_DONE,
  serveConnectors,
  version,
  XDR,
} from "./test/fixtures";

const main = () => screen.getByRole("main");

async function open(path: string, roles: string[], id = "admin2") {
  serveMe(roles, [], id);
  serveConnectors({ caller: id });
  return renderApp(path, { entityDrawer: false });
}

const V2 = `/admin/connectors/${XDR}/versions/2`;
const V3 = `/admin/connectors/${XDR}/versions/3`;

describe("the version page", { timeout: 20_000 }, () => {
  it("shows commit, hashes, people and the justification as text", async () => {
    await open(V2, ["platform_admin"]);
    await within(main()).findByRole("heading", { level: 1, name: /defender-xdr version 2/ });
    const facts = within(main()).getByRole("region", { name: "Commit, people and hashes" });
    expect(facts.textContent).toContain(SHA.v2);
    expect(facts.textContent).toContain(CONTENT.v2);
    expect(facts.textContent).toContain(COMPILED.v2);
    expect(facts.querySelector('[data-fact="justification"]')?.textContent).toBe(JUSTIFICATION);
  });

  it("renders a justification with markup as text, never as HTML", async () => {
    serveMe(["auditor"], [], "auditor1");
    serveConnectors({ caller: "auditor1" });
    const hostile = 'Change <img src=x onerror="alert(1)"> <script>alert(2)</script> now';
    server.use(
      http.get(apiUrl(`/connectors/${XDR}/versions/2`), () =>
        HttpResponse.json(detail(2, { justification: hostile })),
      ),
    );
    await renderApp(V2, { entityDrawer: false });
    const cell = await waitFor(() => {
      const found = main().querySelector('[data-fact="justification"]');
      if (found === null) throw new Error("not yet");
      return found;
    });
    expect(cell.textContent).toBe(hostile);
    expect(main().querySelector("img")).toBeNull();
    expect(main().querySelector("script")).toBeNull();
  });

  it("the gate refuses admin1 for its own version, with the reason shown", async () => {
    await open(V2, ["platform_admin"], "admin1");
    const panel = await within(main()).findByRole("region", { name: "Promotion gate" });
    const fourEyes = await waitFor(() => {
      const found = panel.querySelector('[data-check="four_eyes"]');
      if (found === null) throw new Error("not yet");
      return found as HTMLElement;
    });
    expect(fourEyes.textContent).toContain("Not passed");
    expect(fourEyes.textContent).toContain(
      "You wrote this version: another platform admin must promote it.",
    );
    expect(panel.textContent).toContain("The gate refuses the promotion.");
    const promote = within(main()).getByRole("button", { name: "Promote to PROD" });
    expect(promote).toHaveProperty("disabled", true);
    const reasons = document.getElementById(promote.getAttribute("aria-describedby") ?? "");
    expect(reasons?.textContent).toContain("You wrote this version");
  });

  it("shows every gate check in order with its evidence", async () => {
    await open(V2, ["platform_admin"]);
    const panel = await within(main()).findByRole("region", { name: "Promotion gate" });
    await within(panel).findByText("You may promote this version.");
    const names = [...panel.querySelectorAll("[data-check]")].map((li) =>
      li.getAttribute("data-check"),
    );
    expect(names).toEqual([
      "schema",
      "kinds",
      "guardrails",
      "replay",
      "read_purity",
      "scenarios",
      "shadow",
      "dependencies",
      "owner_approval",
      "lint",
      "four_eyes",
      "justification",
    ]);
    expect(panel.textContent).toContain("3 of 3 reviewed polls, 0 missing items");
    expect(panel.textContent).toContain("Not needed: the version changes reads only.");
    expect(panel.textContent).toContain(JUSTIFICATION);
  });

  it("promotes with the confirmed hashes, the reviewed shadow runs and a justification", async () => {
    const { user } = await open(V2, ["platform_admin"], "admin2");
    const promoted = capture(
      "post",
      `/connectors/${XDR}/versions/2/promote-prod`,
      200,
      version(2, {
        status: "in_prod",
        promotedBy: "admin2",
        promotedAt: "2026-11-03T11:00:00Z",
        restorePrevious: "allowed",
      }),
    );
    await within(main()).findByText("You may promote this version.");
    const button = within(main()).getByRole("button", { name: "Promote to PROD" });
    await waitFor(() => expect(button).toHaveProperty("disabled", false));
    await user.click(button);
    const dialog = await screen.findByRole("dialog", { name: /Promote defender-xdr version 2/ });
    const submit = within(dialog).getByRole("button", { name: "Promote to PROD" });
    expect(submit).toHaveProperty("disabled", true);
    const justification = within(dialog).getByRole("textbox", { name: "Justification" });
    await user.type(justification, "Too short");
    expect(within(dialog).getByText("At least 20 characters, please.")).toBeTruthy();
    expect(justification.getAttribute("aria-invalid")).toBe("true");
    await user.clear(justification);
    await user.type(justification, "  Promote the native Graph mapping, CHG-48291.  ");
    await user.type(within(dialog).getByRole("textbox", { name: "Review note" }), "Shadow clean");
    await user.click(within(dialog).getByRole("radio", { name: /Never returns by rollback/ }));
    expect(submit).toHaveProperty("disabled", true);
    await user.click(within(dialog).getByRole("checkbox", { name: /I reviewed the changes/ }));
    await user.click(submit);
    await waitFor(() => expect(promoted.count()).toBe(1));
    expect(promoted.bodies[0]).toEqual({
      commitSha: SHA.v2,
      contentSha256: CONTENT.v2,
      compiledSha256: COMPILED.v2,
      scriptHashes: [],
      reviewedShadowRunIds: [SHADOW_DONE],
      missingConfirmed: false,
      justification: "Promote the native Graph mapping, CHG-48291.",
      restorePrevious: "blocked",
      note: "Shadow clean",
    });
  });

  it("a refused promotion replaces the checklist with the server's gate and says why", async () => {
    const { user } = await open(V2, ["platform_admin"], "admin2");
    server.use(
      http.post(apiUrl(`/connectors/${XDR}/versions/2/promote-prod`), () =>
        HttpResponse.json(
          {
            code: "conflict",
            message: "Promotion refused",
            details: {
              reason: "scenarios_failed",
              gate: gate("admin2", { scenarios: "scenarios_failed" }),
            },
          },
          { status: 409 },
        ),
      ),
    );
    await within(main()).findByText("You may promote this version.");
    await user.click(within(main()).getByRole("button", { name: "Promote to PROD" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByRole("textbox", { name: "Justification" }),
      "Promote the native Graph mapping, CHG-48291.",
    );
    await user.type(within(dialog).getByRole("textbox", { name: "Review note" }), "ok");
    await user.click(within(dialog).getByRole("checkbox", { name: /I reviewed the changes/ }));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain(
      "A check or scenario failed in TEST.",
    );
    const panel = within(main()).getByRole("region", { name: "Promotion gate" });
    await waitFor(() => expect(panel.textContent).toContain("The gate refuses the promotion."));
  });

  it("deploys a validated version with the justification checked as it is typed", async () => {
    const { user } = await open(V3, ["platform_admin"], "admin1");
    const deployed = capture(
      "post",
      `/connectors/${XDR}/versions/3/deploy-test`,
      200,
      version(3, {
        status: "in_test",
        deployedBy: "admin1",
        deployedAt: "2026-11-03T11:00:00Z",
        justification: JUSTIFICATION,
      }),
    );
    await user.click(await within(main()).findByRole("button", { name: "Deploy to TEST" }));
    const dialog = await screen.findByRole("dialog", { name: /Deploy defender-xdr version 3/ });
    const submit = within(dialog).getByRole("button", { name: "Deploy to TEST" });
    const field = within(dialog).getByRole("textbox", { name: "Justification" });
    await user.type(field, "A first line long enough{Enter}and a second");
    expect(within(dialog).getByText(/no line breaks or control characters/)).toBeTruthy();
    expect(submit).toHaveProperty("disabled", true);
    await user.clear(field);
    await user.type(field, " Native Graph mapping for Defender XDR, CHG-48291 ");
    expect(submit).toHaveProperty("disabled", false);
    await user.click(submit);
    await waitFor(() => expect(deployed.count()).toBe(1));
    expect(deployed.bodies[0]).toEqual({
      commitSha: SHA.v3,
      contentSha256: CONTENT.v3,
      justification: "Native Graph mapping for Defender XDR, CHG-48291",
    });
  });

  it("shows the structural diff wider and narrower in words, and the text diff", async () => {
    await open(`${V2}?against=prod`, ["platform_admin"]);
    const changes = await within(main()).findByRole("region", { name: "Changes" });
    const table = await within(changes).findByRole("table", {
      name: "Version 2 against version 1",
    });
    expect(table.querySelector('[data-direction="wider"]')?.textContent).toContain("Wider");
    expect(table.querySelector('[data-direction="narrower"]')?.textContent).toContain("Narrower");
    expect(table.querySelector('[data-direction="both"]')?.textContent).toContain(
      "Changed (counts as wider)",
    );
    const text = within(changes).getByRole("region", {
      name: /Text diff of connectors\/defender-xdr/,
    });
    expect(text.textContent).toContain("Added: +      occurredAt: /createdDateTime");
    expect(text.textContent).toContain("Removed: -      occurredAt: /@knots.event/occurredAt");
  });

  it("asks the diff against the version chosen", async () => {
    const { user } = await open(V2, ["platform_admin"]);
    const changes = await within(main()).findByRole("region", { name: "Changes" });
    await within(changes).findByRole("table", { name: /against version 1/ });
    const since = requestedUrls.length;
    await user.selectOptions(within(changes).getByRole("combobox", { name: "Compare with" }), "v3");
    await waitFor(() =>
      expect(connectorRequests(since).some((url) => url.endsWith("/diff?against=3"))).toBe(true),
    );
  });

  it("shows the tests, the scenarios with their failures and the shadow, counts only", async () => {
    await open(V2, ["platform_admin"]);
    const tests = await within(main()).findByRole("region", { name: "Tests" });
    await within(tests).findByText("14 of 14 passed, 0 guardrail failures");
    expect(tests.textContent).toContain("rate-limited: wrong error family");
    expect(tests.textContent).toContain(
      "3 polls: 1,260 same, 4 changed, 0 new, 0 missing, 0 errors",
    );
    expect(tests.textContent).toContain("Changed fields: occurredAt");
  });

  it("an approver of the owner team reviews one version without the lists or the gate", async () => {
    const since = requestedUrls.length;
    serveMe(["approver"], ["ciso-office"], "sbrunner");
    serveConnectors({ caller: "sbrunner" });
    server.use(
      http.get(apiUrl(`/connectors/${XDR}/versions/2`), () =>
        HttpResponse.json(detail(2, { actionsChanged: true, ownerApprovalRequired: true })),
      ),
    );
    const { user } = await renderApp(V2, { entityDrawer: false });
    await within(main()).findByText(/Owner review/);
    const approve = await within(main()).findByRole("button", { name: "Approve as owner" });
    const approved = capture("post", `/connectors/${XDR}/versions/2/approve-owner`, 200, {
      subjectType: "connector_version",
      subjectId: "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e02",
      step: 1,
      approverId: "sbrunner",
      decision: "approve",
      note: "ok",
      decidedAt: "2026-11-03T11:00:00Z",
    });
    await user.click(approve);
    const dialog = await screen.findByRole("dialog", { name: /Owner approval/ });
    await user.type(
      within(dialog).getByRole("textbox", { name: "Your note" }),
      "Isolation unchanged",
    );
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Approve as owner" }));
    await waitFor(() => expect(approved.count()).toBe(1));
    expect(approved.bodies[0]).toEqual({
      contentSha256: CONTENT.v2,
      compiledSha256: COMPILED.v2,
      scriptHashes: [],
      note: "Isolation unchanged",
    });
    const asked = connectorRequests(since).map((url) => new URL(url).pathname);
    expect(asked.some((path) => path.endsWith("/promotion-gate"))).toBe(false);
    expect(asked.some((path) => path === "/api/v1/connectors/definitions")).toBe(false);
    expect(asked.some((path) => path === `/api/v1/connectors/${XDR}/versions`)).toBe(false);
    expect(within(main()).queryByRole("button", { name: "Promote to PROD" })).toBeNull();
  });
});
