import { createRoute } from "@tanstack/react-router";
import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { RouteFactory } from "../shell/registry";
import { renderApp } from "../shell/test/render";
import { applyTheme } from "../shell/theme";
import { DecisionProvenance, type DecisionProvenanceProps } from "./DecisionProvenance";
import {
  DECIDED_UEBA,
  DEFAULT_VULN,
  FAILED_DETECTION,
  FAIL_CLOSED_FIREWALL,
  PENDING_SOD,
} from "./test/fixtures";
import { readDecision } from "./types";

/**
 * SM-021: the shared provenance renders every state (pending, decided by a flow, the KNOTS
 * default, fail closed, failed), links the flow version for platform admins only, never
 * shows canary decisions, and leaves restricted score factors out (NFR-07). Includes the
 * accessibility checks of the component in both themes.
 */
type Props = Omit<DecisionProvenanceProps, "decision">;

async function show(value: unknown, props: Props = {}) {
  const decision = readDecision(value);
  if (decision === undefined) throw new Error("not a decision");
  const host: RouteFactory = (parent) => [
    createRoute({
      getParentRoute: () => parent,
      path: "/decision-host",
      component: function Host() {
        return (
          <section aria-label="Host">
            <DecisionProvenance decision={decision} {...props} />
          </section>
        );
      },
    }),
  ];
  await renderApp("/decision-host", {
    featureModules: { "../decisionhost/routes.tsx": { routes: host } },
    entityDrawer: false,
  });
  return screen.findByRole("region", { name: "Host" });
}

describe("DecisionProvenance", () => {
  it("shows a pending decision as a status", async () => {
    const host = await show(PENDING_SOD);
    expect(within(host).getByRole("status").textContent).toBe(
      "Pending: KNOTS Simple Identity Governance decides, usually within a few seconds.",
    );
  });

  it("names the flow version, linked for platform admins", async () => {
    const host = await show(DECIDED_UEBA, { roles: ["platform_admin"] });
    expect(host.textContent).toContain(
      "Decided by KNOTS Simple UEBA, flow simple-ueba v3 (commit 5a7c9e1)",
    );
    const link = within(host).getByRole("link", { name: "Open flow simple-ueba v3" });
    expect(link.getAttribute("href")).toBe("/admin/flows/simple-ueba/versions/3");
  });

  it.each([[["analyst_l2"]], [["soc_lead"]], [["auditor"]], [undefined]])(
    "shows plain text without a link to %s",
    async (roles) => {
      const host = await show(DECIDED_UEBA, { roles });
      expect(host.textContent).toContain("flow simple-ueba v3");
      expect(within(host).queryByRole("link")).toBeNull();
    },
  );

  it("says the KNOTS default decided, and why", async () => {
    const host = await show(DEFAULT_VULN, { roles: ["platform_admin"] });
    expect(host.textContent).toBe(
      "Decided by the KNOTS default of KNOTS Simple Vulnerability Prioritisation: no decision flow in PROD",
    );
    expect(within(host).queryByRole("link")).toBeNull();
  });

  it("says it failed closed, and why", async () => {
    const host = await show(FAIL_CLOSED_FIREWALL);
    const line = host.querySelector("[data-provenance]");
    expect(line?.getAttribute("data-provenance")).toBe("fail_closed");
    expect(line?.textContent).toBe(
      "Failed closed: cannot be judged and counts as high risk (the decision flow's run failed)",
    );
  });

  it("says nothing decided, and why", async () => {
    const host = await show(FAILED_DETECTION);
    expect(host.textContent).toBe("Not decided: the decision flow's answer was rejected");
  });

  it("never shows a canary decision", async () => {
    const host = await show({ ...DECIDED_UEBA, testing: true });
    expect(host.textContent).toBe("");
  });

  it("shows the outcome without restricted factors (HR need-to-know)", async () => {
    const host = await show(DECIDED_UEBA, { showOutcome: true });
    expect(host.textContent).toContain("Score40 of 100");
    expect(host.textContent).toContain(
      "1 restricted factor is not shown and not counted (need-to-know).",
    );
    expect(host.textContent).toContain("VerdictReview");
    expect(host.textContent).not.toContain("70");
  });

  it("shows the full score to a reader the API sent the topic to", async () => {
    const host = await show(DECIDED_UEBA, { showOutcome: true, needToKnow: ["hr"] });
    expect(host.textContent).toContain("Score70 of 100");
    expect(host.textContent).not.toContain("restricted");
  });

  it("shows the verdict and risk of an assessment", async () => {
    const host = await show(FAIL_CLOSED_FIREWALL, { showOutcome: true });
    expect(host.textContent).toContain("VerdictCannot be judged");
    expect(host.textContent).toContain("RiskHigh");
  });
});

describe.each(["light", "dark"] as const)("DecisionProvenance a11y, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  it.each([PENDING_SOD, DECIDED_UEBA, DEFAULT_VULN, FAIL_CLOSED_FIREWALL, FAILED_DETECTION])(
    "names links, uses no inline style and no heading",
    async (value) => {
      const host = await show(value, { roles: ["platform_admin"], showOutcome: true });
      for (const link of within(host).queryAllByRole("link")) {
        expect(link.textContent?.trim()).toBeTruthy();
      }
      expect(host.querySelectorAll("[style]")).toHaveLength(0);
      expect(host.querySelectorAll("h1, h2, h3, h4, h5, h6")).toHaveLength(0);
      for (const list of host.querySelectorAll("dl")) {
        expect(list.getAttribute("aria-label")).toBe("Outcome");
      }
    },
  );
});
