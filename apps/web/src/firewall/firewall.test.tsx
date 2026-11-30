import { operations, schemas } from "@vibesoar/contracts-ts";
import { render, screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { changeRecordId, readDecision } from "./decision";
import { entityViews } from "./entityViews";

/**
 * SM-011: the risk assessment of a firewall change on its work item ("Assessment
 * pending", then the result with its findings and the flow version), and the
 * recertification selection of a rule in the entity drawer.
 */
const CHANGE = "FW-CHG-48231";
const RULE_88 = "firewall_rule:fw-zh-01-88";
const AT = "2026-10-30T09:00:00Z";

function decision(status: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "6d0f3c55-6d2e-4b55-9c4f-1b8d1a0e9a11",
    point: "firewall_change_risk",
    capability: "firewall_policy",
    stage: "assess",
    subject: `ticket:${CHANGE}`,
    status,
    requestedAt: AT,
    decidedAt: status === "pending" ? null : AT,
    ...extra,
  };
}

const DECIDED = decision("decided", {
  decidedBy: { flowId: "simple-firewall-risk", version: 1, commitSha: "5".repeat(40) },
  assessment: {
    subject: `ticket:${CHANGE}`,
    verdict: "review",
    riskClass: "medium",
    findings: [
      {
        kind: "blocks_traffic",
        severity: "medium",
        messageKey: "firewall.change.blocks_traffic",
        fields: { affectedFlows: 1, affectedSources: 1, windowDays: 90 },
      },
      {
        kind: "widens",
        severity: "high",
        messageKey: "firewall.change.widens",
        fields: { dimension: "sources" },
      },
    ],
  },
});

const FALLBACK = decision("fallback", {
  fallbackReason: "no_flow",
  assessment: {
    subject: `ticket:${CHANGE}`,
    verdict: "unknown",
    riskClass: "high",
    findings: [{ kind: "no_decision", severity: "high", messageKey: "decision.fallback.no_flow" }],
  },
});

function serveChange(assessment: Record<string, unknown> | null) {
  const base = operations["getTicket"]?.response as Record<string, unknown>;
  const ticket = schemas.GetTicketResponse.parse({
    ...base,
    id: CHANGE,
    type: "firewall_change",
    title: "Narrow rule #88 Office-Clients-to-Srv-Finance-SMB",
    state: "open",
    slaPolicyId: null,
    sla: [],
  });
  const change = schemas.GetFirewallChangeResponse.parse({
    ...(operations["getFirewallChange"]?.response as Record<string, unknown>),
    ticketId: CHANGE,
    ruleId: RULE_88,
  });
  const record = schemas.GetEntityResponse.parse({
    ...(operations["getEntity"]?.response as Record<string, unknown>),
    id: changeRecordId(RULE_88, CHANGE),
    kind: "firewall_rule",
    attributes: assessment === null ? { record: "firewall_change" } : { assessment },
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

describe("the risk assessment of a firewall change", () => {
  it("shows Assessment pending until KNOTS Simple has decided", async () => {
    serveChange(decision("pending"));
    const panel = await assessmentPanel();
    expect(within(panel).getByRole("status").textContent).toContain("Assessment pending");
    expect(panel.textContent).toContain("Until then it counts as high risk.");
    expect(panel.textContent).toContain("It approves nothing");
  });

  it("shows the verdict, the risk, the findings and the flow version", async () => {
    serveChange(DECIDED);
    const panel = await assessmentPanel();
    await within(panel).findByText("Review closely");
    const kitSeverityInsideRiskDd = within(panel).getByText("Medium", {
      selector: "dd [data-severity]",
    });
    expect(kitSeverityInsideRiskDd.getAttribute("data-severity")).toBe("medium");
    expect(kitSeverityInsideRiskDd.closest("dd")?.getAttribute("data-risk")).toBe("medium");
    const items = within(panel)
      .getAllByRole("listitem")
      .map((li) => li.textContent);
    expect(items).toEqual([
      "Medium 1 flows from 1 sources in the last 90 days would be denied.",
      "High The change widens the rule: more sources.",
    ]);
    expect(panel.textContent).toContain(
      "By KNOTS Simple Firewall Rule Management, flow simple-firewall-risk v1",
    );
  });

  it("says when the KNOTS default failed closed", async () => {
    serveChange(FALLBACK);
    const panel = await assessmentPanel();
    await within(panel).findByText("Cannot be judged");
    expect(panel.textContent).toContain(
      "Not assessed by a decision flow: no decision flow in PROD.",
    );
    expect(panel.textContent).toContain("By the KNOTS default: no decision flow in PROD");
  });

  it("shows nothing for a FW-CHG without a change record", async () => {
    serveChange(null);
    await renderApp(`/tickets/${CHANGE}`);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("region", { name: "Risk assessment" })).toBeNull();
  });
});

describe("the recertification selection of a rule", () => {
  const View = entityViews[0]?.component;

  it("names the reasons and who selected the rule", () => {
    expect(View).toBeDefined();
    if (View === undefined) return;
    const selection = {
      ...decision("decided", {
        point: "firewall_recertification",
        subject: "firewall_rule:fw-zh-01-12",
        decidedBy: { flowId: "simple-firewall-recert", version: 1, commitSha: "5".repeat(40) },
      }),
      assessment: {
        subject: "firewall_rule:fw-zh-01-12",
        verdict: "selected",
        riskClass: "medium",
        findings: [
          { kind: "orphaned", severity: "medium", messageKey: "firewall.recert.orphaned" },
          {
            kind: "unused",
            severity: "medium",
            messageKey: "firewall.recert.unused",
            fields: { unusedDays: 90 },
          },
        ],
      },
    };
    render(
      <I18nProvider>
        <View
          entityId="firewall_rule:fw-zh-01-12"
          kind="firewall_rule"
          attributes={{ recertificationSelection: selection }}
          headingLevel={3}
        />
      </I18nProvider>,
    );
    const panel = screen.getByRole("region", { name: "Recertification selection" });
    expect(within(panel).getByText("Selected for recertification")).toBeTruthy();
    expect(panel.textContent).toContain("No request ticket is recorded for the rule (orphaned).");
    expect(panel.textContent).toContain("The rule has not matched any traffic for 90 days.");
    expect(panel.textContent).toContain("flow simple-firewall-recert v1");
    expect(within(panel).getByRole("heading", { level: 3 })).toBeTruthy();
  });

  it("renders nothing for a rule without a decision or with a malformed one", () => {
    if (View === undefined) return;
    const { container } = render(
      <I18nProvider>
        <View
          entityId={RULE_88}
          kind="firewall_rule"
          attributes={{ recertificationSelection: { id: 7 }, assessment: "x" }}
          headingLevel={3}
        />
      </I18nProvider>,
    );
    expect(container.textContent).toBe("");
  });
});

describe("reading a decision from entity attributes", () => {
  it("keeps only well-formed parts", () => {
    const read = readDecision({
      id: "d",
      status: "decided",
      decidedBy: { flowId: "Not A Slug", version: 1 },
      fallbackReason: 3,
      assessment: {
        verdict: "review",
        riskClass: "high",
        findings: [
          { kind: "widens", severity: "high", messageKey: "firewall.change.widens", fields: [] },
          { kind: "x" },
          "nope",
        ],
      },
    });
    expect(read?.decidedBy).toBeNull();
    expect(read?.fallbackReason).toBeNull();
    expect(read?.findings).toEqual([
      { kind: "widens", severity: "high", messageKey: "firewall.change.widens", fields: {} },
    ]);
    expect(readDecision({ id: "d", status: "maybe" })).toBeUndefined();
    expect(readDecision(null)).toBeUndefined();
  });
});
