import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { schemas } from "@vibesoar/contracts-ts";
import type { ReactNode } from "react";
import { describe, expect, it } from "vitest";

import { serveMe, workItem } from "../findings/test/helpers";
import { I18nProvider } from "../i18n";
import { ReportTriagePanel } from "../reports/ReportTriagePanel";
import { createQueryClient } from "../shell/queryClient";
import { PhishingVerdict } from "./PhishingVerdict";
import { findingKey, suggestedTriage, type PhishingTriage } from "./verdict";

const BY_FLOW = { flowId: "simple-phishing-triage", version: 1 };

const MALICIOUS: PhishingTriage = {
  status: "decided",
  verdict: "malicious",
  decidedBy: BY_FLOW,
  findings: [
    {
      kind: "auth_failed",
      severity: "medium",
      messageKey: "phishing.finding.auth_failed",
      fields: { spf: "fail", dkim: "none", dmarc: "fail" },
    },
    {
      kind: "campaign_match",
      severity: "medium",
      messageKey: "phishing.finding.campaign_match",
      fields: { reports: 3, reporters: 3 },
    },
    { kind: "odd", severity: "low", messageKey: "phishing.finding.odd", fields: { x: true } },
  ],
};

const CLEAN: PhishingTriage = {
  status: "decided",
  verdict: "clean",
  decidedBy: BY_FLOW,
  findings: [{ kind: "auth_passed", severity: "low", messageKey: "phishing.finding.auth_passed" }],
};

/**
 * Renders KNOTS Simple Phishing Triage as the triage view does (SM-014), so the tests read
 * the verdict, who decided it, its findings as catalog text, and the triage it pre-fills.
 */
function wrap(children: ReactNode) {
  return (
    <QueryClientProvider client={createQueryClient({ retry: false })}>
      <I18nProvider>{children}</I18nProvider>
    </QueryClientProvider>
  );
}

describe("phishing triage verdict", () => {
  it("suggests a triage from the verdict, never for unknown or pending", () => {
    expect(suggestedTriage(MALICIOUS)).toEqual({ kind: "convert" });
    expect(suggestedTriage({ ...MALICIOUS, verdict: "suspicious" })).toEqual({ kind: "convert" });
    expect(suggestedTriage(CLEAN)).toEqual({ kind: "close", reason: "no_threat" });
    expect(suggestedTriage({ ...CLEAN, verdict: "unknown" })).toBeNull();
    expect(suggestedTriage({ status: "pending", findings: [] })).toBeNull();
    expect(suggestedTriage({ status: "failed", findings: [] })).toBeNull();
    expect(suggestedTriage(undefined)).toBeNull();
  });

  it("maps findings to catalog keys only", () => {
    expect(
      findingKey({
        kind: "auth_passed",
        severity: "low",
        messageKey: "phishing.finding.auth_passed",
      }),
    ).toBe("phishing.finding.auth_passed");
    expect(
      findingKey({
        kind: "auth_passed",
        severity: "low",
        messageKey: "phishing.finding.no_indicator",
      }),
    ).toBe("phishing.finding.other");
    expect(
      findingKey({
        kind: "no_decision",
        severity: "high",
        messageKey: "decision.fallback.no_flow",
      }),
    ).toBe("phishing.finding.failClosed");
  });

  it("shows the verdict, the flow version and the findings as text", () => {
    render(wrap(<PhishingVerdict triage={MALICIOUS} />));
    const section = screen.getByRole("region", { name: "Phishing triage" });
    expect(within(section).getByText("Malicious")).toBeTruthy();
    expect(
      within(section).getByText("by KNOTS Simple Phishing Triage, flow simple-phishing-triage v1"),
    ).toBeTruthy();
    const items = within(section)
      .getAllByRole("listitem")
      .map((li) => li.textContent);
    expect(items).toEqual([
      "Sender authentication failed (SPF fail, DKIM none, DMARC fail).",
      "3 reports of the same mail from 3 people.",
      "A finding KNOTS cannot show in this view.",
    ]);
    expect(section.textContent).toContain("Suggested: convert into an incident.");
  });

  it("says when the assessment is pending, failed closed or missing", () => {
    const { rerender } = render(
      wrap(<PhishingVerdict triage={{ status: "pending", findings: [] }} />),
    );
    expect(screen.getByRole("status").textContent).toContain("Assessment pending");
    rerender(
      wrap(
        <PhishingVerdict
          triage={{
            status: "fallback",
            verdict: "unknown",
            findings: [
              { kind: "no_decision", severity: "high", messageKey: "decision.fallback.no_flow" },
            ],
          }}
        />,
      ),
    );
    expect(screen.getByText("Unknown")).toBeTruthy();
    expect(screen.getByText(/by the KNOTS default: fail closed/)).toBeTruthy();
    expect(screen.getByText("No flow decided: KNOTS failed closed.")).toBeTruthy();
    expect(screen.getByText(/No suggestion/)).toBeTruthy();
    rerender(wrap(<PhishingVerdict triage={{ status: "failed", findings: [] }} />));
    expect(screen.getByText("No verdict: triage this report yourself.")).toBeTruthy();
  });

  it("pre-fills the triage of a clean report: close first, reason no threat", async () => {
    serveMe(["analyst_l1"]);
    const ticket = schemas.GetTicketResponse.parse({
      ...workItem({
        id: "SEC-RPT-50121",
        type: "security_report",
        title: "Newsletter",
        state: "triage",
      }),
      assigneeId: "rkeller",
    });
    const user = userEvent.setup();
    render(wrap(<ReportTriagePanel ticket={ticket} verdict={CLEAN} />));
    const panel = await screen.findByRole("region", { name: "Triage" });
    const close = await within(panel).findByRole("button", { name: "Close with reason" });
    const buttons = within(panel)
      .getAllByRole("button")
      .map((b) => b.textContent);
    expect(buttons[0]).toBe("Close with reason");
    expect(within(panel).getByText(/Suggested: close as no threat/)).toBeTruthy();
    await user.click(close);
    expect(within(panel).getByRole("radio", { name: "No threat found" })).toHaveProperty(
      "checked",
      true,
    );
  });

  it("keeps convert first for a malicious report and leaves the reason open", async () => {
    serveMe(["analyst_l1"]);
    const ticket = schemas.GetTicketResponse.parse({
      ...workItem({
        id: "SEC-RPT-50122",
        type: "security_report",
        title: "Invoice",
        state: "triage",
      }),
      assigneeId: "rkeller",
    });
    const user = userEvent.setup();
    render(wrap(<ReportTriagePanel ticket={ticket} verdict={MALICIOUS} />));
    const panel = await screen.findByRole("region", { name: "Triage" });
    const close = await within(panel).findByRole("button", { name: "Close with reason" });
    expect(within(panel).getAllByRole("button")[0]?.textContent).toContain("Convert to incident");
    await user.click(close);
    expect(within(panel).getByRole("radio", { name: "No threat found" })).toHaveProperty(
      "checked",
      false,
    );
  });
});
