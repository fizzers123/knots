import { operations, schemas, type EntityMaskedField } from "@vibesoar/contracts-ts";
import { render, screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { changeRecordId } from "./decision";
import { entityViews } from "./entityViews";

/**
 * AN-109: the change record's assessment follows the change's masking. Where the record's
 * `maskedFields` names `attributes.assessment`, the panel on the work item and the entity
 * drawer's view keep the "Risk assessment" card and show the CID placeholder, decided from
 * the list only; a cleared reader's record shows the assessment as before.
 */
const CHANGE = "FW-CHG-48231";
const RULE_88 = "firewall_rule:fw-zh-01-88";
const AT = "2026-10-30T09:00:00Z";
const DECIDED = {
  id: "6d0f3c55-6d2e-4b55-9c4f-1b8d1a0e9a11",
  point: "firewall_change_risk",
  capability: "firewall_policy",
  stage: "assess",
  subject: `ticket:${CHANGE}`,
  status: "decided",
  requestedAt: AT,
  decidedAt: AT,
  decidedBy: { flowId: "simple-firewall-risk", version: 1, commitSha: "5".repeat(40) },
  assessment: {
    subject: `ticket:${CHANGE}`,
    verdict: "review",
    riskClass: "medium",
    findings: [],
  },
};

function serveRecord(
  attributes: Record<string, unknown>,
  maskedFields: readonly EntityMaskedField[],
) {
  const base = operations["getTicket"]?.response as Record<string, unknown>;
  const ticket = schemas.GetTicketResponse.parse({
    ...base,
    id: CHANGE,
    type: "firewall_change",
    title: "Narrow rule #88 Office-Clients-to-Srv-Finance-SMB",
    state: "closed",
    slaPolicyId: null,
    sla: [],
  });
  const change = schemas.GetFirewallChangeResponse.parse({
    ...(operations["getFirewallChange"]?.response as Record<string, unknown>),
    ticketId: CHANGE,
    ruleId: RULE_88,
  });
  const record = schemas.GetEntityResponse.parse({
    id: changeRecordId(RULE_88, CHANGE),
    kind: "firewall_rule",
    displayName: `Rule #88 change ${CHANGE}`,
    attributes: { record: "firewall_change", ...attributes },
    maskedFields,
  });
  server.use(
    http.get(apiUrl(`/tickets/${CHANGE}`), () => HttpResponse.json(ticket)),
    http.get(apiUrl(`/tickets/${CHANGE}/context`), () => HttpResponse.json([])),
    http.get(apiUrl(`/tickets/${CHANGE}/children`), () => HttpResponse.json([])),
    http.get(apiUrl(`/firewall/changes/${CHANGE}`), () => HttpResponse.json(change)),
    http.get(apiUrl(`/entities/${changeRecordId(RULE_88, CHANGE)}`), () =>
      HttpResponse.json(record),
    ),
  );
}

async function assessmentPanel(): Promise<HTMLElement> {
  await renderApp(`/tickets/${CHANGE}`);
  return screen.findByRole("region", { name: "Risk assessment" });
}

describe("a change record's masked assessment", () => {
  it("shows the placeholder on the work item where the record names it", async () => {
    serveRecord({ assessment: null }, ["attributes.assessment"]);
    const panel = await assessmentPanel();
    expect(panel.getAttribute("data-decision-status")).toBe("masked");
    expect(panel.querySelector("[data-cid-masked='true']")).not.toBeNull();
    expect(panel.textContent).toContain("Client data masked");
  });

  it("shows the assessment to a cleared reader, whose record names nothing", async () => {
    serveRecord({ assessment: DECIDED }, []);
    const panel = await assessmentPanel();
    await within(panel).findByText("Review closely");
    expect(panel.querySelector("[data-cid-masked='true']")).toBeNull();
  });
});

describe("the entity drawer's decision view of a masked record", () => {
  const View = entityViews[0]?.component;

  it("shows the placeholder where maskedFields names the assessment", () => {
    if (View === undefined) throw new Error("the decision view is registered first");
    render(
      <I18nProvider>
        <View
          entityId={changeRecordId(RULE_88, CHANGE)}
          kind="firewall_rule"
          attributes={{ record: "firewall_change", assessment: null }}
          maskedFields={["attributes.assessment"]}
          headingLevel={3}
        />
      </I18nProvider>,
    );
    const panel = screen.getByRole("region", { name: "Risk assessment" });
    expect(panel.querySelector("[data-cid-masked='true']")).not.toBeNull();
    expect(within(panel).getByRole("heading", { level: 3 })).toBeTruthy();
  });

  it("renders nothing for a record without an assessment that names nothing", () => {
    if (View === undefined) throw new Error("the decision view is registered first");
    const { container } = render(
      <I18nProvider>
        <View
          entityId={changeRecordId(RULE_88, CHANGE)}
          kind="firewall_rule"
          attributes={{ record: "firewall_change", assessment: null }}
          maskedFields={[]}
          headingLevel={3}
        />
      </I18nProvider>,
    );
    expect(container.textContent).toBe("");
  });
});
