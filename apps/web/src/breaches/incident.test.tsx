import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, serveMe, serveTicket, workItem } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  BREACH,
  INCIDENT,
  obligation,
  record,
  REGIMES,
  SECRET,
  VOCABULARIES,
} from "./test/fixtures";

const INCIDENT_FIELDS = {
  id: INCIDENT,
  type: "incident",
  title: "Malware contained on LAPTOP-ZH-0412",
  state: "contained",
  priority: "high",
  classification: "confidential",
  assignmentGroupId: "soc-l2",
};

function child(state: string) {
  return workItem({
    id: BREACH,
    type: "data_breach",
    title: "Mailbox reachable with stolen session cookies",
    state,
    classification: "confidential",
    assignmentGroupId: "dpo-ch",
    parentId: INCIDENT,
  });
}

function serveIncident({
  children = [] as unknown[],
  outage = false,
  obligations = [] as unknown[],
} = {}) {
  serveTicket(INCIDENT_FIELDS);
  const down = () =>
    HttpResponse.json(
      apiError("service_unavailable", SECRET, { reason: "privacy_config_unavailable" }),
      {
        status: 503,
      },
    );
  server.use(
    http.get(apiUrl("/breaches/vocabularies"), () =>
      outage ? down() : HttpResponse.json(VOCABULARIES),
    ),
    http.get(apiUrl(`/tickets/${INCIDENT}/children`), () => HttpResponse.json(children)),
    http.get(apiUrl(`/tickets/${BREACH}/reporting`), () => HttpResponse.json(obligations)),
    http.get(apiUrl("/reporting/regimes"), () => HttpResponse.json(REGIMES)),
  );
}

describe("Possible personal-data breach", () => {
  it("is offered to the incident's team and opens a breach of the chosen controller", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveIncident();
    const { user } = await renderApp(`/tickets/${INCIDENT}`);
    const section = await screen.findByTestId("incident-breaches");
    await user.click(
      within(section).getByRole("button", { name: "Possible personal-data breach" }),
    );
    const form = within(section).getByRole("form", {
      name: "Open a possible personal-data breach",
    });
    await user.selectOptions(within(form).getByLabelText("Controller"), "example-privatbank-ag");
    await user.type(
      within(form).getByLabelText("Title"),
      "Mailbox reachable with stolen session cookies",
    );
    await user.type(
      within(form).getByLabelText("Why this is the moment of awareness"),
      "The stealer's log shows the mail session was taken.",
    );
    const created = record("post", "/breaches", 201, child("new"));
    await user.click(within(form).getByRole("button", { name: "Open breach" }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect(created[0]).toMatchObject({
      controllerId: "example-privatbank-ag",
      parentId: INCIDENT,
      title: "Mailbox reachable with stolen session cookies",
      discoveredRationale: "The stealer's log shows the mail session was taken.",
      classification: "confidential",
    });
    expect(typeof (created[0] as { discoveredAt: unknown }).discoveredAt).toBe("string");
    expect(await within(section).findByText(/routed to the controller's DPO team/)).toBeTruthy();
  });

  it("is not offered to a reader outside the incident's team or the DPO teams", async () => {
    serveMe(["auditor"], [], "aweber");
    serveIncident();
    await renderApp(`/tickets/${INCIDENT}`);
    await screen.findByRole("heading", { level: 1, name: /Malware contained/ });
    expect(screen.queryByRole("button", { name: "Possible personal-data breach" })).toBeNull();
  });

  it("refusals are shown by their code, never by their text", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveIncident();
    const { user } = await renderApp(`/tickets/${INCIDENT}`);
    const section = await screen.findByTestId("incident-breaches");
    await user.click(
      within(section).getByRole("button", { name: "Possible personal-data breach" }),
    );
    const form = within(section).getByRole("form", {
      name: "Open a possible personal-data breach",
    });
    await user.selectOptions(within(form).getByLabelText("Controller"), "eu-subsidiary");
    await user.type(within(form).getByLabelText("Title"), "Print spool files");
    await user.type(
      within(form).getByLabelText("Why this is the moment of awareness"),
      "Processor report.",
    );
    record(
      "post",
      "/breaches",
      422,
      apiError("validation_failed", SECRET, {
        field: "discoveredAt",
        reason: "discovered_before_parent",
      }),
    );
    await user.click(within(form).getByRole("button", { name: "Open breach" }));
    expect(await within(form).findByText(/earlier than the incident's discovery/)).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });
});

describe("the incident's breaches", () => {
  it("lists each breach with its state and next deadline, labelled by kind", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveIncident({
      children: [child("assessing")],
      obligations: [
        obligation("fadp-art24", [
          { ruleId: "report", dueAt: "2026-10-30T07:42:00Z", metAt: null, kind: "target" },
        ]),
        obligation(
          "gdpr-art33",
          [{ ruleId: "notification", dueAt: "2026-10-31T07:42:00Z", metAt: null }],
          {
            assessment: {
              status: "not_applicable",
              criteriaMet: [],
              rationale: "Swiss controller.",
            },
          },
        ),
      ],
    });
    await renderApp(`/tickets/${INCIDENT}`);
    const section = await screen.findByTestId("incident-breaches");
    const item = await within(section).findByText("Mailbox reachable with stolen session cookies");
    const row = item.closest("li") as HTMLElement;
    expect(within(row).getByText("Assessing")).toBeTruthy();
    expect(
      await within(row).findByText("Next: Report to the FDPIC (FADP Art. 24 report to the FDPIC)"),
    ).toBeTruthy();
    expect(within(row).getByText("Bank target")).toBeTruthy();
    expect(within(row).queryByText("Legal deadline")).toBeNull();
  });

  it("a breach whose clocks the reader may not see shows its state only", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveIncident({ children: [child("assessing")] });
    server.use(
      http.get(apiUrl(`/tickets/${BREACH}/reporting`), () =>
        HttpResponse.json(apiError("not_found", SECRET), { status: 404 }),
      ),
    );
    await renderApp(`/tickets/${INCIDENT}`);
    const section = await screen.findByTestId("incident-breaches");
    expect(
      await within(section).findByText("The clocks of this breach are not shown to you."),
    ).toBeTruthy();
  });

  it("a breach API outage degrades only this section; the incident page loads", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    serveIncident({ outage: true });
    server.use(
      http.get(apiUrl(`/tickets/${INCIDENT}/children`), () =>
        HttpResponse.json(apiError("service_unavailable", SECRET), { status: 503 }),
      ),
    );
    await renderApp(`/tickets/${INCIDENT}`);
    expect(
      await screen.findByRole("heading", { level: 1, name: /Malware contained/ }),
    ).toBeTruthy();
    const section = await screen.findByTestId("incident-breaches");
    expect(
      await within(section).findByText(/Breach handling is not available right now/),
    ).toBeTruthy();
    expect(
      within(section).queryByRole("button", { name: "Possible personal-data breach" }),
    ).toBeNull();
    expect(await screen.findByRole("region", { name: "Activity" })).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });
});
