import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";

import { apiError, capture, serveMe, serveTicket } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * The suppression views (FT-030 step 2c) against MSW: "Suppress similar" with the preview,
 * the approval steps and refusals in plain words; the button disabled for a high signal;
 * the review of a suspended suppression (SOC lead, not the creator, note required); the
 * suspend-all confirmation after its dry run; the inbox row of a suppression step; the
 * incident's context lines. Every person, host and address is fictional.
 */
const PRINTER_SIGNAL = {
  id: "2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9",
  sourceId: "fortianalyzer",
  externalId: "20261120-prt07",
  kind: "alert",
  severity: "medium",
  title: "tcp_port_scan from 198.51.100.110 (anomaly)",
  observedAt: "2026-11-20T07:07:12Z",
  receivedAt: "2026-11-20T07:07:40Z",
  entityRefs: ["ip:198.51.100.110", "ip:192.0.2.40"],
  ticketId: null,
  disposition: "new",
  classification: "internal",
};
const STEALER = {
  ...PRINTER_SIGNAL,
  id: "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
  sourceId: "defender-endpoint",
  severity: "high",
  title: "Credential stealer detected on LAPTOP-ZH-0412",
  entityRefs: ["device:laptop-zh-0412"],
  ticketId: "SEC-INC-48213",
  disposition: "correlated",
};
const DC_SIGNAL = {
  ...PRINTER_SIGNAL,
  id: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
  sourceId: "sentinel",
  severity: "low",
  title: "Privileged account used outside the change window",
  entityRefs: ["device:dc-zh-01"],
  ticketId: "SEC-INC-48050",
  disposition: "correlated",
};
const PREVIEW = operations["previewSuppression"]?.response as Record<string, unknown>;
const DETAIL = operations["getSuppression"]?.response as {
  suppression: Record<string, unknown>;
  [key: string]: unknown;
};
const SUPPRESSION = DETAIL.suppression;

function serveSignal(signal: Record<string, unknown>) {
  server.use(http.get(apiUrl(`/signals/${String(signal["id"])}`), () => HttpResponse.json(signal)));
}

function servePreview(body: Record<string, unknown>) {
  return capture("post", "/suppressions/preview", 200, body);
}

/** The teams of the realm the dialog's new home is chosen from (FT-092). */
function serveTeams() {
  const team = (id: string, name: string, capability: string) => ({
    id,
    name,
    capability,
    topic: "detection_response",
    members: [],
  });
  server.use(
    http.get(apiUrl("/assignment-groups"), () =>
      HttpResponse.json([
        team("malware-analysis", "Malware Analysis", "sandbox"),
        team("soc-l1", "SOC L1", "detection"),
      ]),
    ),
  );
}

async function openDialog() {
  serveMe(["analyst_l1"], ["malware-analysis", "soc-l1"], "avogel");
  serveTeams();
  serveSignal(PRINTER_SIGNAL);
  const rendered = await renderApp(`/signals/${PRINTER_SIGNAL.id}`);
  await rendered.user.click(
    await screen.findByRole("button", { name: /Suppress signals similar to tcp_port_scan/ }),
  );
  const dialog = await screen.findByRole("dialog", { name: "Suppress similar signals" });
  return { ...rendered, dialog };
}

describe("suppress similar", { timeout: 20_000 }, () => {
  it("prefills the scope, previews 30 days with the steps and requests it", async () => {
    const preview = servePreview({ ...PREVIEW, matched: 24, uncheckedKeys: ["category"] });
    const ticket = capture("post", "/tickets", 201, {
      ...(operations["createTicket"]?.response as Record<string, unknown>),
      id: "SEC-PRB-48995",
      type: "problem",
    });
    const created = capture("post", "/suppressions", 201, {
      ...SUPPRESSION,
      state: "requested",
      startsAt: null,
      ticketId: "SEC-PRB-48995",
    });
    const { user, dialog } = await openDialog();
    const d = within(dialog);
    expect(d.getByText("fortianalyzer")).toBeTruthy();
    expect((d.getByLabelText("Title text") as HTMLInputElement).value).toBe("tcp_port_scan");
    expect(
      (d.getByRole("checkbox", { name: "ip:198.51.100.110" }) as HTMLInputElement).checked,
    ).toBe(true);
    expect((d.getByRole("checkbox", { name: "ip:192.0.2.40" }) as HTMLInputElement).checked).toBe(
      false,
    );
    const request = d.getByRole("button", { name: "Request the suppression" });
    expect((request as HTMLButtonElement).disabled).toBe(true);

    await user.type(
      d.getByLabelText("Reason (20 to 500 characters)"),
      "Printer discovery of PRT-ZH-01 every hour, reported as a port scan.",
    );
    await user.click(d.getByRole("button", { name: "Preview the last 30 days" }));
    const result = await d.findByRole("region", { name: "What it would have matched" });
    expect(within(result).getByText(/24 signals in the last 30 days/)).toBeTruthy();
    expect(within(result).getByTestId("suppression-preview-unchecked").textContent).toContain(
      "category",
    );
    expect(
      within(within(result).getByRole("list", { name: "Approvals it needs" })).getByText(
        "An L2 analyst or a SOC lead",
      ),
    ).toBeTruthy();
    expect(within(result).getByText("Within the limits.")).toBeTruthy();
    const sent = preview.bodies[0] as { scope: Record<string, unknown>; expiresAt: string };
    expect(sent.scope).toEqual({
      sourceId: "fortianalyzer",
      kinds: ["alert"],
      severities: ["medium"],
      detection: { titlePrefix: "tcp_port_scan" },
      entities: ["ip:198.51.100.110"],
    });
    expect(sent.expiresAt).toMatch(/Z$/);

    expect((request as HTMLButtonElement).disabled).toBe(false);
    await user.click(request);
    expect(
      await d.findByText(/SUP-1 requested\. It hides nothing until it is approved\./),
    ).toBeTruthy();
    expect(ticket.bodies[0]).toMatchObject({ type: "problem", assignmentGroupId: "soc-l1" });
    expect(created.bodies[0]).toMatchObject({
      ticketId: "SEC-PRB-48995",
      reason: "Printer discovery of PRT-ZH-01 every hour, reported as a port scan.",
    });
  });

  it("a changed input asks for a new preview before the request", async () => {
    servePreview(PREVIEW);
    const { user, dialog } = await openDialog();
    const d = within(dialog);
    await user.type(d.getByLabelText("Reason (20 to 500 characters)"), "x".repeat(25));
    await user.click(d.getByRole("button", { name: "Preview the last 30 days" }));
    await d.findByRole("region", { name: "What it would have matched" });
    await user.click(d.getByRole("checkbox", { name: "ip:192.0.2.40" }));
    expect(d.getByText("The inputs changed: preview again before you request it.")).toBeTruthy();
    expect(
      (d.getByRole("button", { name: "Request the suppression" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("names each refusal in plain words and offers no request", async () => {
    servePreview({
      ...PREVIEW,
      refusals: ["tier0_scope", "scope_too_wide_for_role", "creating_ticket_invalid"],
    });
    serveMe(["analyst_l1"], ["soc-l1"], "avogel");
    serveTicket({
      id: "SEC-INC-48050",
      type: "incident",
      title: "Privileged account used outside the change window",
      state: "resolved",
      assignmentGroupId: "soc-l1",
    });
    server.use(
      http.get(apiUrl("/signals"), () =>
        HttpResponse.json({ items: [DC_SIGNAL], nextCursor: null }),
      ),
    );
    const { user } = await renderApp("/tickets/SEC-INC-48050");
    const panel = await screen.findByRole("region", { name: "Suppressions" });
    await user.click(
      await within(panel).findByRole("button", { name: /Suppress signals similar to Privileged/ }),
    );
    const d = within(await screen.findByRole("dialog", { name: "Suppress similar signals" }));
    expect(d.getByText("This work item (SEC-INC-48050)")).toBeTruthy();
    expect((d.getByLabelText("Title text") as HTMLInputElement).value).toBe(
      "Privileged account used outside the change window",
    );
    await user.type(d.getByLabelText("Reason (20 to 500 characters)"), "x".repeat(25));
    await user.click(d.getByRole("button", { name: "Preview the last 30 days" }));
    const refused = within(await d.findByRole("list", { name: "Refused" }));
    const items = refused.getAllByRole("listitem").map((li) => li.getAttribute("data-reason"));
    expect(items).toEqual(["tier0_scope", "scope_too_wide_for_role", "creating_ticket_invalid"]);
    expect(refused.getByText(/A tier-0 system is in the scope/)).toBeTruthy();
    expect(refused.getByText(/wider or longer than your role may request/)).toBeTruthy();
    expect(
      (d.getByRole("button", { name: "Request the suppression" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("shows the refusals of a refused request with their codes", async () => {
    servePreview(PREVIEW);
    capture(
      "post",
      "/suppressions",
      422,
      apiError("unprocessable", "Refused", {
        reason: "too_many_active_for_source",
        reasons: ["too_many_active_for_source", "not_a_code"],
      }),
    );
    const { user, dialog } = await openDialog();
    const d = within(dialog);
    await user.click(d.getByLabelText("An existing work item"));
    await user.type(d.getByLabelText("Work item ID"), "SEC-PRB-48990");
    await user.type(d.getByLabelText("Reason (20 to 500 characters)"), "x".repeat(25));
    await user.click(d.getByRole("button", { name: "Preview the last 30 days" }));
    await d.findByRole("region", { name: "What it would have matched" });
    await user.click(d.getByRole("button", { name: "Request the suppression" }));
    const alert = await d.findByRole("alert");
    expect(within(alert).getAllByRole("listitem")).toHaveLength(1);
    expect(alert.textContent).toContain(
      "The limit of active suppressions for this source is reached.",
    );
  });

  it("is disabled for a high signal, with the reason", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveSignal(STEALER);
    await renderApp(`/signals/${STEALER.id}`);
    const button = await screen.findByRole("button", {
      name: /Suppress signals similar to Credential/,
    });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(button.getAttribute("data-blocked")).toBe("severity_not_suppressible");
    expect(screen.getByTestId("suppress-blocked").textContent).toContain(
      "High and critical signals are never suppressed",
    );
  });

  it("a suppressed signal names its suppression and expiry", async () => {
    serveMe(["analyst_l1"], ["soc-l1"], "avogel");
    serveSignal({ ...PRINTER_SIGNAL, disposition: "suppressed", suppressionId: "SUP-1" });
    await renderApp(`/signals/${PRINTER_SIGNAL.id}`);
    const link = await screen.findByTestId("suppressed-by");
    expect(await within(link).findByText(/^Suppressed by SUP-1 until /)).toBeTruthy();
    expect(link.getAttribute("href")).toBe("/suppressions/SUP-1");
  });
});

describe("the suppression page", { timeout: 20_000 }, () => {
  function serveDetail(suppression: Record<string, unknown>) {
    server.use(
      http.get(apiUrl("/suppressions/SUP-1"), () =>
        HttpResponse.json({ ...DETAIL, suppression: { ...SUPPRESSION, ...suppression } }),
      ),
    );
  }

  it("lets a SOC lead other than the creator resume a suspended one, with a note", async () => {
    serveMe(["soc_lead"], ["soc-leads"], "kzimmermann");
    serveDetail({ state: "suspended", reviewReason: "review_required" });
    const reviewed = capture("post", "/suppressions/SUP-1/review", 200, SUPPRESSION);
    const { user } = await renderApp("/suppressions/SUP-1");
    const review = await screen.findByRole("region", { name: "Review" });
    await user.click(within(review).getByRole("button", { name: "Review" }));
    const resume = within(review).getByRole("button", { name: "Resume" }) as HTMLButtonElement;
    expect(resume.disabled).toBe(true);
    await user.type(within(review).getByLabelText("Note (20 to 500 characters)"), "too short");
    expect(resume.disabled).toBe(true);
    await user.type(
      within(review).getByLabelText("Note (20 to 500 characters)"),
      ": the high alert was the patch run.",
    );
    await user.click(resume);
    expect(await screen.findByText("Resumed.")).toBeTruthy();
    expect(reviewed.bodies[0]).toEqual({
      decision: "resume",
      note: "too short: the high alert was the patch run.",
    });
  });

  it("offers the creator no review, and shows a refused review in words", async () => {
    serveMe(["soc_lead"], ["soc-leads"], "avogel");
    serveDetail({ state: "suspended", reviewReason: "review_required" });
    await renderApp("/suppressions/SUP-1");
    const review = await screen.findByRole("region", { name: "Review" });
    expect(within(review).queryByRole("button", { name: "Review" })).toBeNull();
    expect(
      within(review).getByText("The creator never reviews their own suppression."),
    ).toBeTruthy();
  });

  it("flags a match as relevant with a note", async () => {
    serveMe(["analyst_l1"], ["soc-l1"], "avogel");
    serveDetail({ state: "active" });
    const flagged = capture("post", "/suppressions/SUP-1/matches/1/flag", 200, {
      ...SUPPRESSION,
      state: "suspended",
      reviewReason: "review_required",
    });
    const { user } = await renderApp("/suppressions/SUP-1");
    const matches = await screen.findByRole("region", { name: "Matches" });
    await user.click(await within(matches).findByRole("button", { name: /^Flag the match of/ }));
    const dialog = await screen.findByRole("dialog", { name: "Flag this match as relevant" });
    await user.type(
      within(dialog).getByLabelText("Note (20 to 500 characters)"),
      "This sweep came from a host that is not ours.",
    );
    await user.click(within(dialog).getByRole("button", { name: "Flag and suspend" }));
    expect(await screen.findByText(/the suppression is suspended for review/)).toBeTruthy();
    expect(flagged.bodies[0]).toEqual({ note: "This sweep came from a host that is not ours." });
  });
});

describe("suspend all", { timeout: 20_000 }, () => {
  it("counts with a dry run, confirms, then suspends", async () => {
    serveMe(["soc_lead"], ["soc-leads"], "kzimmermann");
    const bodies: unknown[] = [];
    server.use(
      http.post(apiUrl("/suppressions/suspend-all"), async ({ request }) => {
        const body = (await request.json()) as { dryRun: boolean };
        bodies.push(body);
        return HttpResponse.json({ suspendedIds: ["SUP-1", "SUP-2"], dryRun: body.dryRun });
      }),
    );
    const { user } = await renderApp("/suppressions");
    const window = await screen.findByRole("region", { name: "Suspend all suppressions" });
    const check = within(window).getByRole("button", { name: "Suspend all…" }) as HTMLButtonElement;
    expect(check.disabled).toBe(true);
    await user.type(
      within(window).getByLabelText("Reason (20 to 500 characters)"),
      "Major incident: every suppression stops.",
    );
    await user.click(check);
    const dialog = await screen.findByRole("dialog", { name: "Suspend every active suppression?" });
    expect(within(dialog).getByTestId("suspend-all-count").textContent).toBe(
      "This suspends 2 active suppressions: SUP-1, SUP-2.",
    );
    expect(bodies).toEqual([{ reason: "Major incident: every suppression stops.", dryRun: true }]);
    await user.click(within(dialog).getByRole("button", { name: "Suspend them" }));
    expect(await screen.findByTestId("suspend-all-done")).toBeTruthy();
    expect(bodies[1]).toEqual({
      reason: "Major incident: every suppression stops.",
      dryRun: false,
    });
  });

  it("is not offered without the SOC lead role", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    await renderApp("/suppressions");
    await screen.findByRole("region", { name: "Suppressions" });
    expect(screen.queryByRole("region", { name: "Suspend all suppressions" })).toBeNull();
  });
});

describe("the inbox and the incident", { timeout: 20_000 }, () => {
  it("decides a suppression step bound to its hashes", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    const item = {
      subjectType: "suppression",
      subjectId: "SUP-1:1",
      ticketId: "SEC-PRB-48990",
      ticketType: "problem",
      title: "Printer discovery of PRT-ZH-01 reported as a port scan",
      requestedBy: "avogel",
      requesterName: "A. Vogel",
      requestedAt: "2026-11-20T08:00:00Z",
      suppression: {
        suppressionId: "SUP-1",
        revision: 1,
        sourceId: "fortianalyzer",
        width: "entities",
        outcome: "suppress",
        entityCount: 1,
        days: 7,
        renewal: false,
        scopeSha256: "a".repeat(64),
        previewSha256: "b".repeat(64),
        previewMatched: 168,
      },
      step: 1,
      stepsTotal: 1,
      steps: [{ step: 1, label: "suppression_peer", status: "pending" }],
      rule: "suppression",
    };
    server.use(
      http.get(apiUrl("/approvals/inbox"), () =>
        HttpResponse.json({ items: [item], nextCursor: null }),
      ),
    );
    const decided = capture("post", "/suppressions/SUP-1/decision", 200, SUPPRESSION);
    const { user } = await renderApp("/approvals");
    const card = await screen.findByRole("article", { name: /SEC-PRB-48990/ });
    expect(within(card).getByText(/168 signals would have been hidden/)).toBeTruthy();
    expect(within(card).getByRole("link", { name: "SUP-1" })).toBeTruthy();
    await user.click(within(card).getByRole("button", { name: /^Approve/ }));
    await screen.findByText(/SUP-1 \(SEC-PRB-48990\)/);
    expect(decided.bodies[0]).toEqual({
      revision: 1,
      step: "peer",
      decision: "approve",
      scopeSha256: "a".repeat(64),
      previewSha256: "b".repeat(64),
      note: "",
    });
  });

  it("shows on an incident what was suppressed on its entities", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveTicket({
      id: "SEC-INC-48270",
      type: "incident",
      title: "Credential theft on the print server",
      state: "new",
    });
    server.use(
      http.get(apiUrl("/suppressions/context"), () =>
        HttpResponse.json(operations["getSuppressionContext"]?.response as Record<string, unknown>),
      ),
    );
    await renderApp("/tickets/SEC-INC-48270");
    const lines = await screen.findByTestId("suppressed-context");
    expect(lines.textContent).toContain("24 signals on ip:198.51.100.110 were suppressed by SUP-1");
  });

  /**
   * FT-092: a reader who sees a `cid` incident only masked gets 404 (NFR-07): the section
   * shows nothing, not even that it failed; any other failure still says so (NFR-12).
   */
  const contextFailures = [
    [404, "not_found", false],
    [500, "internal", true],
  ] as const;
  it.each(contextFailures)(
    "the incident context answers %i (%s): unavailable shown %s",
    async (status, code, shown) => {
      serveMe(["analyst_l1"], ["soc-l1"], "avogel");
      serveTicket({
        id: "SEC-INC-48271",
        type: "incident",
        title: "Credential theft on a client",
        state: "new",
      });
      let asked = false;
      server.use(
        http.get(apiUrl("/suppressions/context"), () => {
          asked = true;
          return HttpResponse.json(apiError(code, "Not available"), { status });
        }),
      );
      await renderApp("/tickets/SEC-INC-48271");
      await screen.findByRole("heading", { level: 1, name: "Credential theft on a client" });
      await vi.waitFor(() => {
        expect(asked).toBe(true);
      });
      const unavailable = "Suppressed signals could not be loaded.";
      if (shown) {
        expect((await screen.findByText(unavailable)).textContent).toBe(unavailable);
      } else {
        /** The query failed once (no retry): after this, nothing of the section renders. */
        const settled = new Promise((done) => setTimeout(done, 50));
        await settled;
        expect(screen.queryByText(unavailable)).toBeNull();
        expect(screen.queryByTestId("suppressed-context")).toBeNull();
        expect(screen.queryByText("Suppressed signals on these entities")).toBeNull();
      }
    },
  );
});
