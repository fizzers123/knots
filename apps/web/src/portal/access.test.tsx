import { act, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it, onTestFinished, vi } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { SOD_POLL_MS } from "./Sod";
import {
  apiError,
  capture,
  dayFromToday,
  myRequest,
  serveMe,
  SERVER_TEXT,
  setValue,
} from "./test/helpers";

const CATALOG = [
  {
    id: "finance-staff",
    name: "Finance share, read and write",
    description: "Team share of Finance Zurich.",
    kind: "directory_group",
    groupId: "gg-zh-finance",
    riskClass: "low",
    sodConflictsWith: [],
  },
  {
    id: "payments-entry",
    name: "Payments Hub: enter payments",
    kind: "application_role",
    serviceId: "AA-1301",
    riskClass: "high",
    sodConflictsWith: ["payments-release"],
  },
  {
    id: "payments-release",
    name: "Payments Hub: release payments",
    description: "Second signature on outgoing payments.",
    kind: "application_role",
    serviceId: "AA-1301",
    riskClass: "high",
    sodConflictsWith: ["payments-entry"],
  },
];

function serveCatalog() {
  server.use(
    http.get(apiUrl("/portal/entitlements"), ({ request }) => {
      const q = new URL(request.url).searchParams.get("q")?.toLowerCase();
      const items =
        q === undefined ? CATALOG : CATALOG.filter((item) => item.name.toLowerCase().includes(q));
      return HttpResponse.json({ items, nextCursor: null });
    }),
  );
}

type User = Awaited<ReturnType<typeof renderApp>>["user"];

async function next(user: User) {
  await user.click(screen.getByRole("button", { name: "Continue" }));
}

async function fill(
  user: User,
  options: { report?: string; entitlement: RegExp; end?: string; justification: string },
) {
  if (options.report === undefined) {
    await user.click(await screen.findByRole("radio", { name: "Myself (J. Meier)" }));
  } else {
    await user.click(await screen.findByRole("radio", { name: /A person I manage/ }));
    await user.selectOptions(screen.getByLabelText("The person"), options.report);
  }
  await next(user);
  await user.click(await screen.findByRole("radio", { name: options.entitlement }));
  await next(user);
  await screen.findByLabelText("Start");
  if (options.end !== undefined) setValue("End", options.end);
  await next(user);
  await user.type(await screen.findByLabelText("Justification"), options.justification);
  await next(user);
  await screen.findByRole("heading", { level: 2, name: "Step 5 of 5: Review and send" });
}

describe("request access", { timeout: 30_000 }, () => {
  it("warns about an SoD conflict before and after submitting", async () => {
    serveMe();
    serveCatalog();
    const bodies = capture(
      "/portal/access-requests",
      201,
      myRequest({
        ticketId: "ACC-REQ-50140",
        type: "access_request",
        title: "Access request: Payments Hub: release payments",
        state: "waiting_for_approval",
        sodConflicts: [
          {
            entitlementId: "payments-release",
            conflictsWith: "payments-entry",
            heldSince: "2025-03-01T08:00:00Z",
          },
        ],
      }),
    );
    const { user } = await renderApp("/portal/access");
    await user.click(await screen.findByRole("radio", { name: "Myself (J. Meier)" }));
    await next(user);

    const search = await screen.findByLabelText("Search the catalog");
    await user.type(search, "payments");
    await waitFor(() => expect(screen.queryByRole("radio", { name: /Finance share/ })).toBeNull());
    await user.click(screen.getByRole("radio", { name: /Payments Hub: release payments/ }));
    const preview = screen.getByRole("region", { name: "Segregation of duties" });
    expect(preview.textContent).toContain(
      "Payments Hub: release payments must not be held together with:",
    );
    expect(within(preview).getByText("Payments Hub: enter payments")).toBeTruthy();
    await next(user);

    await screen.findByLabelText("Start");
    await next(user);
    expect((await screen.findByRole("alert")).textContent).toContain(
      "End: This entitlement needs an end date.",
    );
    const end = dayFromToday(30);
    setValue("End", end);
    await next(user);
    await user.type(
      await screen.findByLabelText("Justification"),
      "Deputy for the month-end closing.",
    );
    await next(user);
    await screen.findByRole("heading", { level: 2, name: "Step 5 of 5: Review and send" });
    expect(screen.getByRole("region", { name: "Segregation of duties" })).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Send the access request" }));
    await screen.findByRole("heading", { level: 1, name: "Your access request has been sent" });
    expect(screen.getByRole("link", { name: "ACC-REQ-50140" })).toBeTruthy();
    const result = screen.getByRole("region", { name: "Segregation of duties" });
    expect(result.textContent).toContain("The request creates an SoD conflict:");
    expect(result.textContent).toContain(
      "Payments Hub: release payments together with Payments Hub: enter payments (held since March 1, 2025)",
    );

    expect(bodies).toEqual([
      {
        forUserId: "jmeier",
        entitlementId: "payments-release",
        startsAt: new Date(`${dayFromToday(0)}T00:00:00`).toISOString(),
        endsAt: new Date(`${end}T23:59:59`).toISOString(),
        justification: "Deputy for the month-end closing.",
      },
    ]);
  });

  it("says only that a conflict exists when its details are undisclosed", async () => {
    serveMe();
    serveCatalog();
    const bodies = capture(
      "/portal/access-requests",
      201,
      myRequest({
        ticketId: "ACC-REQ-50141",
        type: "access_request",
        title: "Access request for T. Meyer",
        state: "waiting_for_approval",
        sodConflicts: [{ entitlementId: "finance-staff" }],
      }),
    );
    const { user } = await renderApp("/portal/access");
    await fill(user, {
      report: "tmeyer",
      entitlement: /Finance share/,
      justification: "New joiner in Finance accounting.",
    });
    expect(screen.getByText("Tim Meyer")).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Segregation of duties" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Send the access request" }));
    await screen.findByRole("heading", { level: 1, name: "Your access request has been sent" });
    const result = screen.getByRole("region", { name: "Segregation of duties" });
    expect(result.textContent).toContain("An SoD conflict exists.");
    expect(result.textContent).not.toContain("undisclosed");
    expect(result.textContent).not.toContain("together with");
    expect(bodies).toEqual([
      expect.objectContaining({ forUserId: "tmeyer", entitlementId: "finance-staff" }),
    ]);
    expect(bodies[0]).not.toHaveProperty("endsAt");
  });

  it("shows the conflict once KNOTS Simple Identity Governance has assessed it", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    onTestFinished(() => {
      vi.useRealTimers();
    });
    serveMe();
    serveCatalog();
    const pending = myRequest({
      ticketId: "ACC-REQ-50142",
      type: "access_request",
      title: "Access request: Payments Hub: release payments",
      state: "waiting_for_approval",
      createdAt: new Date().toISOString(),
      sodConflicts: [],
    });
    capture("/portal/access-requests", 201, pending);
    let reads = 0;
    server.use(
      http.get(apiUrl("/portal/requests/ACC-REQ-50142"), () => {
        reads += 1;
        return HttpResponse.json({
          ...pending,
          sodConflicts: [
            {
              entitlementId: "payments-release",
              conflictsWith: "payments-entry",
              heldSince: null,
            },
          ],
        });
      }),
    );
    const { user } = await renderApp("/portal/access");
    await fill(user, {
      entitlement: /Payments Hub: release payments/,
      end: dayFromToday(30),
      justification: "Deputy for the month-end closing.",
    });
    await user.click(screen.getByRole("button", { name: "Send the access request" }));
    await screen.findByRole("heading", { level: 1, name: "Your access request has been sent" });
    expect(
      screen.getByText(
        "KNOTS Simple Identity Governance checks the segregation of duties of this request. A conflict it finds is shown here and to the approvers.",
      ),
    ).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Segregation of duties" })).toBeNull();
    await act(() => vi.advanceTimersByTimeAsync(SOD_POLL_MS));
    const foundByTheAssessment = await screen.findByRole(
      "region",
      { name: "Segregation of duties" },
      { timeout: 8_000 },
    );
    expect(foundByTheAssessment.textContent).toContain(
      "Payments Hub: release payments together with Payments Hub: enter payments (also requested)",
    );
    expect(reads).toBeGreaterThanOrEqual(1);
  });

  it("checks the person in the browser before asking the server", async () => {
    serveMe();
    const { user } = await renderApp("/portal/access");
    await next(user);
    expect((await screen.findByRole("alert")).textContent).toContain(
      "For whom: Please choose for whom the access is.",
    );
    await user.click(screen.getByRole("radio", { name: /A person I manage/ }));
    const person = screen.getByLabelText("The person");
    const directReports = within(person)
      .getAllByRole("option")
      .map((option) => option.textContent);
    expect(directReports).toEqual(["Choose a person", "Tim Meyer", "Paula Muster"]);
    await next(user);
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain("Please choose the person."),
    );
    expect(person.getAttribute("aria-invalid")).toBe("true");
  });

  it("skips 'For whom' when nobody reports to the caller: the request is for them", async () => {
    serveMe(undefined, []);
    serveCatalog();
    const bodies = capture(
      "/portal/access-requests",
      201,
      myRequest({
        ticketId: "ACC-REQ-50141",
        type: "access_request",
        title: "Access request: Finance share",
        state: "waiting_for_approval",
      }),
    );
    const { user } = await renderApp("/portal/access");
    const main = screen.getByRole("main");
    await within(main).findByRole("heading", { level: 2, name: "Step 1 of 4: Entitlement" });
    expect(screen.queryByRole("radio", { name: /A person I manage/ })).toBeNull();
    expect(within(main).getByRole("navigation", { name: "Progress" }).textContent).not.toMatch(
      /For whom/,
    );
    expect(
      within(main).getByText(
        "This request is for you (J. Meier). Access for another person is requested by their line manager.",
      ),
    ).toBeTruthy();
    await user.click(await screen.findByRole("radio", { name: /Finance share/ }));
    await next(user);
    await screen.findByLabelText("Start");
    await next(user);
    await user.type(await screen.findByLabelText("Justification"), "Month-end closing.");
    await next(user);
    await within(main).findByRole("heading", { level: 2, name: "Step 4 of 4: Review and send" });
    expect(within(main).getByText("Myself (J. Meier)")).toBeTruthy();
    expect(within(main).queryByRole("button", { name: /^Change For whom/ })).toBeNull();
    expect(within(main).getByRole("button", { name: /^Change Entitlement/ })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Send the access request" }));
    await screen.findByRole("heading", { level: 1, name: "Your access request has been sent" });
    expect(bodies).toEqual([
      expect.objectContaining({ forUserId: "jmeier", entitlementId: "finance-staff" }),
    ]);
  });

  it.each([
    [
      { field: "forUserId", reason: "not_requestable_for" },
      "Step 1 of 5: For whom",
      "The person: Access can be requested only for yourself or for a person who reports to you.",
    ],
    [
      { field: "entitlementId", reason: "already_requested" },
      "Step 2 of 5: Entitlement",
      "Entitlement: You already hold or have requested this entitlement.",
    ],
    [
      { field: "entitlementId", reason: "not_in_catalog" },
      "Step 2 of 5: Entitlement",
      "This entitlement cannot be requested.",
    ],
    [
      { field: "entitlementId", reason: "no_line_manager" },
      "Step 2 of 5: Entitlement",
      "No line manager can approve this request.",
    ],
    [
      { field: "entitlementId", reason: "no_service_owner" },
      "Step 2 of 5: Entitlement",
      "No service owner can approve this request for you.",
    ],
    [
      { field: "endsAt", reason: "too_long" },
      "Step 3 of 5: Period",
      "End: The period is too long for this entitlement.",
    ],
    [
      { field: "justification", reason: "possible_client_data" },
      "Step 4 of 5: Justification",
      "Please remove it: the portal must not hold client data.",
    ],
  ])("maps the refusal %o to its step and a catalog message", async (details, step, text) => {
    serveMe();
    serveCatalog();
    capture("/portal/access-requests", 422, apiError("validation_failed", details));
    const { user } = await renderApp("/portal/access");
    await fill(user, {
      report: "tmeyer",
      entitlement: /Finance share/,
      justification: "New joiner in Finance accounting.",
    });
    await user.click(screen.getByRole("button", { name: "Send the access request" }));
    await within(screen.getByRole("main")).findByRole("heading", { level: 2, name: step });
    const summary = await screen.findByRole("alert");
    expect(summary.textContent).toContain(text);
    expect(document.body.textContent).not.toContain(SERVER_TEXT);
  });
});
