import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, capture, serveMe, serveTicket } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { CASE_ID, insiderCase, TRIGGER_ID } from "./test/fixtures";

const INCIDENT = {
  id: TRIGGER_ID,
  type: "incident",
  title: "DLP: client list copied to removable media",
  state: "in_progress",
  classification: "cid",
  assignmentGroupId: "insider-risk",
};
const GROUPS = [
  {
    id: "soc-l2",
    name: "SOC L2",
    capability: "detection",
    topic: "detection_response",
    members: ["rkeller"],
  },
  {
    id: "insider-risk",
    name: "Insider Risk",
    capability: "ueba",
    topic: "detection_response",
    members: ["pfrei"],
  },
];
const SUMMARY = "The subject copied a client list to a USB stick, per the DLP alert.";

function signal(sourceId: string, refs: string[]) {
  return {
    id: "0b6f6c8e-5d0a-4a52-9a3e-2b5f3f2b9a24",
    sourceId,
    externalId: "dlp-0001",
    kind: "alert",
    severity: "high",
    title: "Client list copied to removable media",
    observedAt: "2026-10-27T07:41:00Z",
    receivedAt: "2026-10-27T07:41:30Z",
    entityRefs: refs,
    ticketId: TRIGGER_ID,
    disposition: "correlated",
    classification: "cid",
  };
}

async function openIncident(
  who: { id: string; roles: string[]; groups: string[] },
  signals = [signal("dlp-gateway", ["user:u10227", "device:laptop-zh-0322"])],
  incident: typeof INCIDENT = INCIDENT,
) {
  serveMe(who.roles, who.groups, who.id);
  serveTicket(incident);
  server.use(
    http.get(apiUrl("/assignment-groups"), () => HttpResponse.json(GROUPS)),
    http.get(apiUrl("/signals"), ({ request }) => {
      const ticketId = new URL(request.url).searchParams.get("ticketId");
      return HttpResponse.json({ items: ticketId === TRIGGER_ID ? signals : [], nextCursor: null });
    }),
  );
  return renderApp(`/tickets/${TRIGGER_ID}`);
}

const PFREI = { id: "pfrei", roles: ["analyst_l2"], groups: ["insider-risk"] };

describe("Open insider case", { timeout: 20_000 }, () => {
  it("opens a case from the DLP incident with its prefilled trigger and the subject of its signals", async () => {
    const opened = capture("post", "/insider-cases", 201, insiderCase({ state: "open" }));
    const { user } = await openIncident(PFREI);
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    const form = within(panel).getByRole("form", { name: "Open insider case" });
    expect((within(form).getByLabelText("Trigger") as HTMLSelectElement).value).toBe(
      "dlp_incident",
    );
    expect((within(form).getByLabelText("Incident") as HTMLInputElement).value).toBe(TRIGGER_ID);
    expect((within(form).getByLabelText("Classification") as HTMLSelectElement).value).toBe("cid");
    const subject = (await within(form).findByLabelText(/Subject/)) as HTMLSelectElement;
    expect([...subject.options].map((o) => o.value)).toEqual(["", "user:u10227"]);
    await user.type(within(form).getByLabelText("Why this incident concerns the subject"), SUMMARY);
    await user.click(within(form).getByRole("button", { name: "Open the case" }));
    await waitFor(() =>
      expect(opened.bodies).toEqual([
        {
          trigger: { kind: "dlp_incident", reference: TRIGGER_ID, summary: SUMMARY },
          subjectEntityId: "user:u10227",
          assignmentGroupId: "insider-risk",
          classification: "cid",
          descriptionMd: "",
        },
      ]),
    );
    const link = await within(panel).findByRole("link", { name: CASE_ID });
    expect(link.getAttribute("href")).toBe(`/insider-cases/${CASE_ID}`);
  });

  it("offers no classification below a cid incident's (AN-047, IR1)", async () => {
    const { user } = await openIncident(PFREI);
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    const select = within(panel).getByLabelText("Classification") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["cid"]);
    expect(select.value).toBe("cid");
  });

  it("offers confidential and above for a confidential incident, confidential first", async () => {
    const { user } = await openIncident(PFREI, undefined, {
      ...INCIDENT,
      classification: "confidential",
    });
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    const select = within(panel).getByLabelText("Classification") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["confidential", "cid"]);
    expect(select.value).toBe("confidential");
  });

  it("suggests a security incident when no DLP source saw the incident", async () => {
    const { user } = await openIncident(PFREI, [signal("defender-xdr", ["user:u10227"])]);
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    await within(panel).findByLabelText(/Subject/);
    expect((within(panel).getByLabelText("Trigger") as HTMLSelectElement).value).toBe(
      "security_incident",
    );
  });

  it("says so when no user is named in the incident's signals (IRG4)", async () => {
    const { user } = await openIncident(PFREI, [signal("dlp-gateway", ["device:laptop-zh-0322"])]);
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    expect(
      await within(panel).findByText(/No user is named in this incident's signals/),
    ).toBeTruthy();
  });

  it.each([
    ["trigger_ueba_not_allowed", "IRG1", /never the trigger of a case/],
    ["subject_not_in_trigger", "IRG4", /not named in the trigger/],
    ["legal_entity_not_covered", "IRG8", /legal entity is not covered/],
    ["trigger_not_by_person", "IRG2", /opened by a person/],
    ["classification_below_trigger", "IR1", /never classified below its trigger/],
  ])("shows the refusal %s with its floor, never the API's text", async (reason, floor, text) => {
    capture(
      "post",
      "/insider-cases",
      reason === "trigger_not_by_person" ? 403 : 422,
      apiError("validation_failed", "Demo Employee C is u10227", {
        reason,
        floor,
        reasons: [reason],
      }),
    );
    const { user } = await openIncident(PFREI);
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    const form = within(panel).getByRole("form", { name: "Open insider case" });
    await within(form).findByLabelText(/Subject/);
    await user.type(within(form).getByLabelText("Why this incident concerns the subject"), SUMMARY);
    await user.click(within(form).getByRole("button", { name: "Open the case" }));
    const alert = await within(form).findByRole("alert");
    expect(alert.textContent).toMatch(text);
    expect(alert.textContent).toContain(`guardrail ${floor}`);
    expect(panel.textContent).not.toContain("Demo Employee C");
  });

  it("shows the outage of the insider configuration as the reason", async () => {
    capture(
      "post",
      "/insider-cases",
      503,
      apiError("internal", "x", { reason: "insider_config_unavailable", domain: "insider" }),
    );
    const { user } = await openIncident(PFREI);
    const panel = await screen.findByTestId("open-insider-case");
    await user.click(within(panel).getByRole("button", { name: "Open insider case" }));
    const form = within(panel).getByRole("form", { name: "Open insider case" });
    await within(form).findByLabelText(/Subject/);
    await user.type(within(form).getByLabelText("Why this incident concerns the subject"), SUMMARY);
    await user.click(within(form).getByRole("button", { name: "Open the case" }));
    expect((await within(form).findByRole("alert")).textContent).toMatch(
      /insider configuration cannot be loaded/,
    );
  });

  it.each([
    [
      "a SOC analyst outside the owning team",
      { id: "rkeller", roles: ["analyst_l2"], groups: ["soc-l2"] },
    ],
    [
      "an L1 analyst of the owning team",
      { id: "l1", roles: ["analyst_l1"], groups: ["insider-risk"] },
    ],
    ["the auditor", { id: "aweber", roles: ["auditor"], groups: [] }],
  ])("is not offered to %s", async (_who, person) => {
    await openIncident(person);
    await screen.findByRole("heading", { level: 1 });
    await screen.findByText(INCIDENT.title);
    expect(screen.queryByTestId("open-insider-case")).toBeNull();
    expect(screen.queryByRole("button", { name: "Open insider case" })).toBeNull();
  });
});
