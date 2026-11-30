import { render, screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { I18nProvider } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { userIdOf, userRiskHref } from "./paths";
import { UebaScoreView } from "./UebaScoreView";

/**
 * The risk page of a user (FT-020): every state against MSW. The departing relationship
 * manager u10227 (SEC-INC-48198) as SOC L1 sees it (HR masked) and as a holder of the
 * topic (HR shown), two sources side by side, no score, not found, a failed load, and
 * "Report a possible account compromise" with its errors. All people, hosts and numbers
 * are fictional.
 */
const PATH = "/ueba/users/u10227";
const AT = ["2026-10-20T08:17:00Z", "2026-10-25T08:17:00Z", "2026-10-29T08:17:00Z"];
const DEFAULT_BY = { kind: "default", fallbackReason: "no_flow" };
const HR_MASKED = {
  id: "hr_signals",
  label: "HR signals",
  status: "restricted",
  evidenceKind: "hr",
  needToKnow: "hr",
  maxPoints: 24,
};
const HR_SHOWN = {
  ...HR_MASKED,
  status: "observed",
  points: 16,
  observed: "In notice period, no role change",
  evidence: { noticePeriod: 1, roleChange: 0 },
};

function factors(hr: Record<string, unknown>): Record<string, unknown>[] {
  return [
    {
      id: "off_hours_activity",
      label: "Off-hours activity",
      status: "observed",
      evidenceKind: "sign_ins",
      points: 18,
      maxPoints: 18,
      observed: "4 day(s) with off-hours sign-ins, peer median 0",
      evidence: { offHoursDays: 4, peerMedian: 0 },
    },
    {
      id: "bulk_downloads",
      label: "Bulk downloads or staging",
      status: "observed",
      evidenceKind: "data_access",
      points: 24,
      maxPoints: 24,
      observed: "3 day(s) with at least 500 files read, last 2026-10-26",
      evidence: { bulkDays: 3, threshold: 500 },
    },
    {
      id: "unusual_sign_in_location",
      label: "Unusual sign-in location",
      status: "observed",
      evidenceKind: "sign_ins",
      points: 20,
      maxPoints: 20,
      observed: "New for the peer group: Konstanz, unknown location",
      evidence: { places: 3, unusualPlaces: 2 },
    },
    hr,
    {
      id: "malware_on_own_device",
      label: "Malware on own device",
      status: "observed",
      evidenceKind: "endpoint",
      points: 0,
      maxPoints: 14,
      observed: "None in 30 days",
      evidence: { alerts: 0 },
    },
  ];
}

function history(revealed: boolean): Record<string, unknown>[] {
  return [0, 8, 62].map((score, index) => ({
    at: AT[index],
    score,
    band: score >= 60 ? "high" : "low",
    ...(revealed ? { scoreWithRestricted: score + 16 } : {}),
    factorPoints: {
      off_hours_activity: score === 0 ? 0 : 18,
      bulk_downloads: score === 62 ? 24 : 0,
      ...(revealed ? { hr_signals: 16 } : {}),
    },
    scoredBy: DEFAULT_BY,
  }));
}

function builtin(revealed: boolean): Record<string, unknown> {
  return {
    provider: "builtin",
    mode: "builtin",
    score: 62,
    maxScore: 100,
    band: "high",
    verdict: "review",
    complete: true,
    windowDays: 30,
    weightsVersion: "ueba-lite-1",
    computedAt: AT[2],
    scoredBy: DEFAULT_BY,
    peerGroup: { id: "client-advisory-zh-zurich", label: "Client Advisory ZH, Zurich", size: 5 },
    factors: factors(revealed ? HR_SHOWN : HR_MASKED),
    restricted: revealed
      ? {
          needToKnow: "hr",
          masked: false,
          factorIds: ["hr_signals"],
          scoreWithRestricted: 78,
          bandWithRestricted: "high",
          verdictWithRestricted: "review",
        }
      : { needToKnow: "hr", masked: true, factorIds: ["hr_signals"] },
    history: history(revealed),
  };
}

const ALERT_RISK = {
  provider: "exabeam",
  mode: "alert_risk",
  score: 82,
  maxScore: 100,
  band: "high",
  complete: true,
  windowDays: 30,
  weightsVersion: "highest alert risk v1",
  computedAt: AT[2],
  scoredBy: { kind: "product", connectorId: "exabeam" },
  factors: [
    {
      id: "alert_1",
      label: "Multiple Anomalies",
      status: "observed",
      evidenceKind: "other",
      points: 82,
      maxPoints: 100,
      observed:
        "Alert risk score 82 (HIGH), 2026-10-28 02:17 UTC. Rules: First access from a new country.",
      evidence: { riskScore: 82, rules: 1, techniques: 1 },
    },
  ],
  history: [],
};

const PRODUCT = {
  provider: "exabeam",
  mode: "overlay",
  score: 71,
  maxScore: 100,
  band: "high",
  complete: true,
  windowDays: 30,
  weightsVersion: "exabeam",
  computedAt: AT[2],
  scoredBy: { kind: "product", connectorId: "exabeam" },
  factors: [
    {
      id: "abnormal_file_access",
      label: "Abnormal file access",
      status: "observed",
      evidenceKind: "other",
      points: 71,
      maxPoints: 100,
    },
  ],
  history: [],
};

function risk(scores: Record<string, unknown>[]): Record<string, unknown> {
  return {
    userId: "u10227",
    entityId: "user:u10227",
    displayName: "Demo Employee C (u10227)",
    scores,
    tickets: [
      {
        id: "SEC-INC-48198",
        type: "incident",
        title: "[CID masked]",
        state: "in_progress",
        priority: "high",
        classification: "cid",
        createdAt: "2026-10-29T18:05:00Z",
        via: ["signal"],
      },
    ],
    entities: [
      {
        id: "device:laptop-zh-0322",
        kind: "device",
        displayName: "LAPTOP-ZH-0322",
        edgeKind: "logged_on_to",
        outgoing: true,
      },
    ],
  };
}

function serveRisk(body: Record<string, unknown>, status = 200): void {
  server.use(
    http.get(apiUrl("/ueba/users/u10227/risk"), () => HttpResponse.json(body, { status })),
  );
}

async function openPage(body: Record<string, unknown>, roles = ["analyst_l1"]) {
  serveMe(roles, ["soc-l1"], "avogel");
  serveRisk(body);
  const rendered = await renderApp(PATH);
  await screen.findByRole("heading", { level: 1, name: "Demo Employee C (u10227)" });
  return rendered;
}

function factorItem(id: string): HTMLElement {
  const item = document.querySelector<HTMLElement>(`[data-factor="${id}"]`);
  if (item === null) throw new Error(`no factor ${id}`);
  return item;
}

describe("risk page", { timeout: 20_000 }, () => {
  it("tells the departing RM's story to SOC L1 with the HR factor masked", async () => {
    await openPage(risk([builtin(false)]));

    const score = screen.getByRole("region", { name: "Score: KNOTS Simple UEBA" });
    expect(within(score).getByText("62 of 100")).toBeTruthy();
    expect(within(score).getByText("High")).toBeTruthy();
    expect(within(score).getByText("Review")).toBeTruthy();
    expect(within(score).getByText("Client Advisory ZH, Zurich")).toBeTruthy();
    expect(within(score).getByText("KNOTS default")).toBeTruthy();
    expect(within(score).getByText(/1 restricted factor \(hr need-to-know\)/)).toBeTruthy();

    const off = factorItem("off_hours_activity");
    expect(within(off).getByText("Off-hours activity")).toBeTruthy();
    expect(within(off).getByText("Sign-ins")).toBeTruthy();
    expect(within(off).getByText("18 of 18")).toBeTruthy();
    expect(within(off).getByText("Days with off-hours sign-ins")).toBeTruthy();
    expect(within(off).getByText("Peer group median")).toBeTruthy();
    expect(within(off).getByText("Points over time: 0 → 18 → 18")).toBeTruthy();
    expect(within(factorItem("bulk_downloads")).getByText("Data access")).toBeTruthy();
    expect(within(factorItem("bulk_downloads")).getByText("24 of 24")).toBeTruthy();

    const hr = factorItem("hr_signals");
    expect(hr.dataset.status).toBe("restricted");
    expect(within(hr).getByText("Restricted (HR need-to-know)")).toBeTruthy();
    expect(within(hr).getByText(/the value is not shown to you/)).toBeTruthy();
    const page = document.body.textContent ?? "";
    expect(page).not.toMatch(/notice period/i);
    expect(page).not.toContain("78 of 100");

    const historyTable = within(screen.getByRole("region", { name: "Score over time" })).getByRole(
      "table",
    );
    expect(within(historyTable).getAllByRole("row")).toHaveLength(4);
    expect(within(historyTable).queryByText("With restricted factors")).toBeNull();

    const tickets = screen.getByRole("region", { name: "Linked work items" });
    expect(within(tickets).getByRole("link", { name: "SEC-INC-48198" })).toBeTruthy();
    expect(within(tickets).getByText("[CID masked]")).toBeTruthy();
    expect(within(tickets).getByText("Signal")).toBeTruthy();
    const entities = screen.getByRole("region", { name: "Linked entities" });
    expect(within(entities).getByRole("link", { name: "LAPTOP-ZH-0322" })).toBeTruthy();
    expect(within(entities).getByText("logged on to (from this user)")).toBeTruthy();
  });

  it("shows a holder of the topic the HR factor and the score including it", async () => {
    await openPage(risk([builtin(true)]), ["analyst_l2"]);

    const score = screen.getByRole("region", { name: "Score: KNOTS Simple UEBA" });
    expect(within(score).getByText("62 of 100")).toBeTruthy();
    expect(within(score).getByText(/78 of 100, High\. You hold the topic/)).toBeTruthy();
    const hr = factorItem("hr_signals");
    expect(within(hr).getByText("16 of 24")).toBeTruthy();
    expect(within(hr).getByText("In notice period, no role change")).toBeTruthy();
    expect(within(hr).getByText("Notice period")).toBeTruthy();
    const historyTable = within(screen.getByRole("region", { name: "Score over time" })).getByRole(
      "table",
    );
    expect(within(historyTable).getByText("With restricted factors")).toBeTruthy();
    expect(within(historyTable).getByText("78 of 100")).toBeTruthy();
  });

  it("shows each source's score with its name, never one blended number", async () => {
    await openPage(risk([builtin(false), PRODUCT]));

    const builtinScore = screen.getByRole("region", { name: "Score: KNOTS Simple UEBA" });
    const product = screen.getByRole("region", { name: "Score: Product exabeam" });
    expect(within(builtinScore).getByText("62 of 100")).toBeTruthy();
    expect(within(product).getByText("71 of 100")).toBeTruthy();
    expect(within(product).getByText("Product exabeam", { selector: "dd" })).toBeTruthy();
    expect(screen.getByText("Abnormal file access")).toBeTruthy();
    expect(screen.getAllByRole("region", { name: "Score over time" })).toHaveLength(2);
    expect(screen.getByText("No earlier scores.")).toBeTruthy();
  });

  it("marks an alert-risk product's score as its alert risk, next to KNOTS Simple UEBA's", async () => {
    await openPage(risk([builtin(false), ALERT_RISK]));

    const builtinScore = screen.getByRole("region", { name: "Score: KNOTS Simple UEBA" });
    const external = screen.getByRole("region", { name: "Score: Exabeam's alert risk" });
    expect(within(builtinScore).getByText("62 of 100")).toBeTruthy();
    expect(within(builtinScore).getByText("Score")).toBeTruthy();
    expect(within(external).getByText("82 of 100")).toBeTruthy();
    expect(within(external).getByText("Highest alert risk")).toBeTruthy();
    expect(within(external).getByText("Exabeam (alert risk)", { selector: "dd" })).toBeTruthy();
    expect(within(external).getByText(/its public API has no per-user score/)).toBeTruthy();
    expect(within(external).queryByText("Review")).toBeNull();
    /** The alerts behind it, each with Exabeam's own score; no history of its own. */
    const alerts = screen.getByRole("region", { name: "Alerts behind it" });
    expect(within(alerts).getByText("Multiple Anomalies")).toBeTruthy();
    expect(within(alerts).getByText("82 of 100")).toBeTruthy();
    expect(within(alerts).getByText("The product's risk score")).toBeTruthy();
    expect(screen.getAllByRole("region", { name: "Score over time" })).toHaveLength(1);
    const sections = document.querySelectorAll("section[data-provider]");
    expect(
      [...sections].map((e) => [e.getAttribute("data-provider"), e.getAttribute("data-mode")]),
    ).toEqual([
      ["builtin", "builtin"],
      ["exabeam", "alert_risk"],
    ]);
  });

  it("shows only the alert risk when the product is the only source", async () => {
    await openPage(risk([ALERT_RISK]));
    expect(screen.getByRole("region", { name: "Score: Exabeam's alert risk" })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Score: KNOTS Simple UEBA" })).toBeNull();
    expect(
      screen.getByRole("button", { name: "Report a possible account compromise" }),
    ).toBeTruthy();
  });

  it("says when the user has no score and offers no incident", async () => {
    await openPage(risk([]));
    expect(screen.getByText("This user has no UEBA score yet.")).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: "Report a possible account compromise" }),
    ).toBeNull();
    expect(screen.getByRole("region", { name: "Linked work items" })).toBeTruthy();
  });

  it("answers an unknown or hidden user like a missing one", async () => {
    serveMe(["analyst_l1"], ["soc-l1"], "avogel");
    serveRisk({ code: "not_found", message: "User not found" }, 404);
    await renderApp(PATH);
    expect(await screen.findByText("No such user, or you may not see them.")).toBeTruthy();
  });

  it("says when the page could not be loaded and retries", async () => {
    serveMe(["analyst_l1"], ["soc-l1"], "avogel");
    serveRisk({ code: "internal", message: "boom" }, 500);
    const { user } = await renderApp(PATH);
    expect(await screen.findByText("The risk page could not be loaded.")).toBeTruthy();
    serveRisk(risk([builtin(false)]));
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("region", { name: "Score: KNOTS Simple UEBA" })).toBeTruthy();
  });

  it("reports a possible account compromise with a reason, goes to the new incident and never offers an insider risk case (ADR 0029 IRG1)", async () => {
    const { user, router } = await openPage(risk([builtin(false)]));
    const sent = capture("post", "/ueba/users/u10227/cases", 201, {
      id: "SEC-INC-48400",
      type: "incident",
      title:
        "UEBA risk: possible account compromise of Demo Employee C (u10227), scores 62 of 100 (high)",
      descriptionMd: "",
      state: "new",
      priority: "high",
      classification: "confidential",
      cidFields: [],
      assignmentGroupId: "soc-l2",
      createdAt: "2026-10-30T05:00:00Z",
      updatedAt: "2026-10-30T05:00:00Z",
      sla: [],
    });

    await user.click(screen.getByRole("button", { name: "Report a possible account compromise" }));
    const form = screen.getByRole("region", { name: "Possible account compromise of this user" });
    expect(within(form).getByRole("option", { name: "From the band (High)" })).toBeTruthy();
    await user.click(within(form).getByRole("button", { name: "Open the incident" }));
    expect(within(form).getByText("Say why the account may be compromised.")).toBeTruthy();
    expect(sent.count()).toBe(0);

    await user.type(
      within(form).getByLabelText("Why the account may be compromised"),
      "Bulk export after notice.",
    );
    await user.selectOptions(within(form).getByLabelText("Priority"), "critical");
    await user.click(within(form).getByRole("button", { name: "Open the incident" }));

    expect(sent.bodies).toEqual([{ reason: "Bulk export after notice.", priority: "critical" }]);
    expect(screen.queryAllByRole("button", { name: /insider/i })).toEqual([]);
    expect(screen.queryAllByRole("link", { name: /insider/i })).toEqual([]);
    await expect.poll(() => router.state.location.pathname).toBe("/tickets/SEC-INC-48400");
  });

  it.each([
    [403, "forbidden", "You may not open an incident for the detection team."],
    [
      409,
      "conflict",
      "The incident could not be opened: the user has no UEBA score, or the detection team does not exist.",
    ],
    [429, "rate_limited", "Too many incidents in a short time. Try again in a minute."],
  ])("explains a refused incident (%i)", async (status, code, text) => {
    const { user } = await openPage(risk([builtin(false)]));
    capture("post", "/ueba/users/u10227/cases", status, { code, message: "refused" });

    await user.click(screen.getByRole("button", { name: "Report a possible account compromise" }));
    const form = screen.getByRole("region", { name: "Possible account compromise of this user" });
    await user.type(within(form).getByLabelText("Why the account may be compromised"), "Review.");
    await user.click(within(form).getByRole("button", { name: "Open the incident" }));
    expect(await within(form).findByText(text)).toBeTruthy();
    expect(document.body.textContent).not.toContain("refused");
  });
});

describe("risk page link", () => {
  it("is offered from the UEBA score view of a user", () => {
    render(
      <I18nProvider>
        <UebaScoreView
          entityId="user:jmeier"
          kind="user"
          attributes={{
            ueba: { score: 14, band: "low", factors: [], mode: "builtin", source: "ueba" },
          }}
          headingLevel={3}
        />
      </I18nProvider>,
    );
    const link = screen.getByRole("link", { name: "Open the risk page" });
    expect(link.getAttribute("href")).toBe("/ueba/users/jmeier");
  });

  it("knows only user ids the API accepts", () => {
    expect(userIdOf("user:u10227")).toBe("u10227");
    expect(userIdOf("device:laptop-zh-0322")).toBeUndefined();
    expect(userIdOf("user:Bad Name")).toBeUndefined();
    expect(userRiskHref("u10227")).toBe("/ueba/users/u10227");
  });
});
