import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import {
  apiError,
  capture,
  FORM_TYPING_TIMEOUT_MS,
  serveMe,
  serveTicket,
  workItem,
} from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";

/**
 * Security report triage on the ticket page (SEC-RPT): convert to incident (new or
 * join), close with reason, workflow states and error states, against MSW.
 */
const REPORT = {
  id: "SEC-RPT-50120",
  type: "security_report",
  title: "Invoice mail with ZIP attachment",
  state: "triage",
  priority: "high",
  classification: "confidential",
};

/** The report as the API returns it; assigned to the caller (rkeller) unless `assigneeId`. */
function serveReport(state: string, assigneeId: string | null = "rkeller") {
  server.use(
    http.get(apiUrl(`/tickets/${REPORT.id}`), () =>
      HttpResponse.json({ ...workItem({ ...REPORT, state }), assigneeId }),
    ),
  );
}

/** The actions appear once the caller (GET /me) is known. */
async function actionsOnceTheCallerIsKnown(panel: HTMLElement) {
  await within(panel).findByRole("button", { name: "Close with reason" });
}

async function openReport(
  state = "triage",
  roles = ["analyst_l1"],
  assigneeId: string | null = "rkeller",
) {
  serveMe(roles);
  serveReport(state, assigneeId);
  const rendered = await renderApp(`/tickets/${REPORT.id}`);
  const panel = await screen.findByRole("region", { name: "Triage" });
  if (!roles.includes("auditor")) await actionsOnceTheCallerIsKnown(panel);
  return { ...rendered, panel };
}

describe("security report triage", { timeout: FORM_TYPING_TIMEOUT_MS }, () => {
  it("converts a report in triage into a new incident", async () => {
    const convert = capture("post", `/security-reports/${REPORT.id}/conversion`, 201, {
      reportId: REPORT.id,
      incident: workItem({
        id: "SEC-INC-50121",
        type: "incident",
        title: REPORT.title,
        state: "new",
      }),
      created: true,
      signalIds: ["7e9a1c3e-5f7b-4a9d-b1e3-f5a7c9e1b3d5"],
    });
    const { user, panel } = await openReport();
    expect(
      within(panel).getByText("In triage: convert it into an incident or close it with a reason."),
    ).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));

    const form = within(panel);
    expect((form.getByLabelText("Incident title") as HTMLInputElement).value).toBe(REPORT.title);
    /** A new incident is at least as restricted as the report. */
    const classification = form.getByLabelText("Classification") as HTMLSelectElement;
    expect([...classification.options].map((o) => o.value)).toEqual(["confidential", "cid"]);
    await user.selectOptions(form.getByLabelText("Priority"), "critical");
    await user.type(form.getByLabelText("Internal note"), "Same campaign as SEC-INC-48213.");
    const reply = form.getByLabelText("Reply to the requester");
    await user.clear(reply);
    await user.type(reply, "Confirmed as phishing. Thank you.");
    await user.click(form.getByRole("button", { name: "Convert to incident" }));

    const status = await within(panel).findByRole("status");
    expect(status.textContent).toContain("converted into the new incident");
    expect(within(status).getByRole("link", { name: "SEC-INC-50121" })).toBeTruthy();
    expect(status.textContent).toContain("Signals moved: 1.");
    expect(convert.bodies).toEqual([
      {
        title: REPORT.title,
        priority: "critical",
        classification: "confidential",
        assignmentGroupId: "soc-l2",
        noteMd: "Same campaign as SEC-INC-48213.",
        outcome: "Confirmed as phishing. Thank you.",
      },
    ]);
  });

  it("joins an existing incident and validates its ID first", async () => {
    const convert = capture("post", `/security-reports/${REPORT.id}/conversion`, 201, {
      reportId: REPORT.id,
      incident: workItem({ id: "SEC-INC-48213", type: "incident", title: "x", state: "contained" }),
      created: false,
    });
    const { user, panel } = await openReport();
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    await user.click(within(panel).getByRole("radio", { name: "Join an existing incident" }));
    const id = within(panel).getByLabelText("Incident ID");
    await user.type(id, "FW-REQ-31402");
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    expect(within(panel).getByText("Enter an incident ID such as SEC-INC-48240.")).toBeTruthy();
    expect(id.getAttribute("aria-invalid")).toBe("true");
    expect(convert.count()).toBe(0);

    await user.clear(id);
    await user.type(id, "sec-inc-48213");
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    const status = await within(panel).findByRole("status");
    expect(status.textContent).toContain("joined the incident");
    expect(convert.bodies[0]).toMatchObject({ incidentId: "SEC-INC-48213", noteMd: "" });
    expect(convert.bodies[0]).not.toHaveProperty("title");
  });

  it("explains a 409 invalid_transition with the allowed next states", async () => {
    capture(
      "post",
      `/security-reports/${REPORT.id}/conversion`,
      409,
      apiError("invalid_transition", "Not allowed", { allowedNextStates: ["closed"] }),
    );
    const { user, panel } = await openReport();
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    const alert = await within(panel).findByRole("alert");
    expect(alert.textContent).toContain("no longer in a state that allows this");
    expect(alert.textContent).toContain("Allowed next states: Closed.");
  });

  it("shows 409 incident_closed when joining a resolved incident", async () => {
    capture(
      "post",
      `/security-reports/${REPORT.id}/conversion`,
      409,
      apiError("incident_closed", "Resolved"),
    );
    const { user, panel } = await openReport();
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    await user.click(within(panel).getByRole("radio", { name: "Join an existing incident" }));
    await user.type(within(panel).getByLabelText("Incident ID"), "SEC-INC-48100");
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    expect((await within(panel).findByRole("alert")).textContent).toBe(
      "That incident is resolved. Choose an open incident.",
    );
  });

  it("closes a new report with a fixed reason and the standard reply", async () => {
    const close = capture(
      "post",
      `/security-reports/${REPORT.id}/closure`,
      200,
      workItem({ ...REPORT, state: "closed" }),
    );
    const { user, panel } = await openReport("new");
    await user.click(within(panel).getByRole("button", { name: "Close with reason" }));
    await user.click(within(panel).getByRole("button", { name: "Close security report" }));
    expect(within(panel).getByText("Choose a reason.")).toBeTruthy();
    expect(close.count()).toBe(0);

    const reasons = within(panel).getByRole("group", { name: "Reason" });
    expect(
      within(reasons)
        .getAllByRole("radio")
        .map((r) => (r as HTMLInputElement).value),
    ).toEqual(["no_threat", "duplicate", "already_handled", "marketing_or_spam", "other"]);
    await user.click(within(panel).getByRole("radio", { name: "Marketing or spam" }));
    await user.click(within(panel).getByRole("button", { name: "Close security report" }));
    expect((await within(panel).findByRole("status")).textContent).toBe(
      "The security report was closed.",
    );
    expect(close.bodies).toEqual([{ reason: "marketing_or_spam", noteMd: "" }]);
  });

  it("converts a new, unassigned report in one form: assign, triage, convert", async () => {
    const order: string[] = [];
    const record =
      (name: string) =>
      async ({ request }: { request: Request }) => {
        order.push(`${name} ${await request.text()}`);
        return HttpResponse.json({
          ...workItem({ ...REPORT, state: "triage" }),
          assigneeId: "rkeller",
        });
      };
    server.use(
      http.post(apiUrl(`/tickets/${REPORT.id}/assignment`), record("assign")),
      http.post(apiUrl(`/tickets/${REPORT.id}/transitions`), record("transition")),
      http.post(apiUrl(`/security-reports/${REPORT.id}/conversion`), async ({ request }) => {
        order.push(`convert ${(JSON.parse(await request.text()) as { title: string }).title}`);
        return HttpResponse.json(
          {
            reportId: REPORT.id,
            incident: workItem({ id: "SEC-INC-50121", type: "incident", title: "x", state: "new" }),
            created: true,
            signalIds: [],
          },
          { status: 201 },
        );
      }),
    );
    const { user, panel } = await openReport("new", ["analyst_l1"], null);
    expect(
      within(panel).getByText(/New report: convert it into an incident or close it/),
    ).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    expect(
      within(panel).getByText(/assigns the report to you if nobody has it, moves it to Triage/),
    ).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    await within(panel).findByText(/converted into the new incident/);
    expect(order).toEqual([
      'assign {"assigneeId":"rkeller"}',
      'transition {"toState":"triage","noteMd":""}',
      `convert ${REPORT.title}`,
    ]);
  });

  it("stops at the first refusal and names the step", async () => {
    const calls: string[] = [];
    server.use(
      http.post(apiUrl(`/tickets/${REPORT.id}/assignment`), () => {
        calls.push("assign");
        return HttpResponse.json(apiError("forbidden", "x"), { status: 403 });
      }),
      http.post(apiUrl(`/tickets/${REPORT.id}/transitions`), () => {
        calls.push("transition");
        return HttpResponse.json({}, { status: 500 });
      }),
      http.post(apiUrl(`/security-reports/${REPORT.id}/conversion`), () => {
        calls.push("convert");
        return HttpResponse.json({}, { status: 500 });
      }),
    );
    const { user, panel } = await openReport("new", ["analyst_l1"], null);
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    const alert = await within(panel).findByRole("alert");
    expect(alert.textContent).toContain(
      "The report could not be assigned to you, so nothing else was done.",
    );
    expect(calls).toEqual(["assign"]);
  });

  it("does not reassign a report someone else has, and converts it after triage", async () => {
    const calls: string[] = [];
    server.use(
      http.post(apiUrl(`/tickets/${REPORT.id}/assignment`), () => {
        calls.push("assign");
        return HttpResponse.json({}, { status: 500 });
      }),
      http.post(apiUrl(`/tickets/${REPORT.id}/transitions`), () => {
        calls.push("transition");
        return HttpResponse.json(
          apiError("invalid_transition", "x", { allowedNextStates: ["closed"] }),
          {
            status: 409,
          },
        );
      }),
    );
    const assignedToRkellersTeammate = "avogel";
    const { user, panel } = await openReport("new", ["analyst_l1"], assignedToRkellersTeammate);
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    await user.click(within(panel).getByRole("button", { name: "Convert to incident" }));
    const alert = await within(panel).findByRole("alert");
    expect(alert.textContent).toContain("could not be moved to Triage, so it was not converted.");
    expect(alert.textContent).toContain("Allowed next states: Closed.");
    expect(calls).toEqual(["transition"]);
  });

  it("comes first after the context, before the affected hosts", async () => {
    await openReport();
    const main = screen.getByRole("main");
    const triage = within(main).getByRole("region", { name: "Triage" });
    const hosts = await within(main).findByRole("heading", { level: 2, name: "Affected hosts" });
    expect(triage.compareDocumentPosition(hosts) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("never offers Converted as a plain state change", async () => {
    await openReport("triage");
    await waitFor(() => expect(screen.getAllByRole("button").length).toBeGreaterThan(3));
    expect(screen.queryByRole("button", { name: /^Converted$/ })).toBeNull();
    expect(screen.queryByRole("option", { name: "Converted" })).toBeNull();
  });

  it("is read only for an auditor", async () => {
    const { panel } = await openReport("triage", ["auditor"]);
    expect(within(panel).queryByRole("button")).toBeNull();
    expect(
      await within(panel).findByText("Only the team working this security report can triage it."),
    ).toBeTruthy();
  });

  it("links the case of a converted report", async () => {
    serveMe(["analyst_l1"]);
    serveTicket({ ...REPORT, state: "converted", parentId: "SEC-INC-48213" });
    await renderApp(`/tickets/${REPORT.id}`);
    const panel = await screen.findByRole("region", { name: "Triage" });
    expect(within(panel).getByRole("link", { name: "SEC-INC-48213" })).toBeTruthy();
    expect(within(panel).queryByRole("button")).toBeNull();
  });

  it("renders nothing on other work item types", async () => {
    serveMe(["analyst_l2"]);
    await renderApp("/tickets/SEC-INC-48213");
    await screen.findByRole("heading", { level: 2, name: "Activity" });
    expect(screen.queryByRole("region", { name: "Triage" })).toBeNull();
  });
});
