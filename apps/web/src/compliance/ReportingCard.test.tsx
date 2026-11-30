import { createRoute } from "@tanstack/react-router";
import { fireEvent, screen, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { RouteFactory } from "../shell/registry";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { ReportingCard } from "./index";
import type { Obligation } from "./queries";
import { formatDateTime, toLocalInputValue } from "./time";

const NOW = "2026-10-30T05:00:00Z";
const TICKET = "SEC-INC-48213";
const BASE = "/tickets/:ticketId/reporting/:regimeId";

/** A host feature that embeds the card the way the ticket view (VS-032) does. */
const hostRoutes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: "/card-host/$ticketId",
    component: function Host() {
      return <ReportingCard ticketId={TICKET} />;
    },
  }),
];

function fixture(): Obligation {
  return structuredClone(
    operations.listReportingObligations?.response as Obligation[],
  )[0] as Obligation;
}

function pending(): Obligation {
  const o = fixture();
  return {
    ...o,
    assessment: {
      status: "pending",
      criteriaMet: [],
      suggestion: o.assessment.suggestion ?? null,
      decidedBy: null,
      decidedAt: null,
      rationale: "",
    },
    submissions: [],
  };
}

function serveObligations(list: Obligation[]) {
  server.use(
    http.get(apiUrl("/tickets/:ticketId/reporting"), () => HttpResponse.json(list as JsonBodyType)),
  );
}

async function renderCard() {
  const rendered = await renderApp(`/card-host/${TICKET}`, {
    featureModules: { "../cardhost/routes.tsx": { routes: hostRoutes } },
  });
  const card = await screen.findByRole("region", { name: "Reporting duty" });
  await within(card).findByRole("heading", { name: "FINMA Guidance 05/2020 cyber attack report" });
  return { ...rendered, card };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("reporting card: assessment", () => {
  it("shows the disclaimer, status, suggestion with evidence links and the decision", async () => {
    const { card } = await renderCard();
    expect(within(card).getByText("Decision support, not legal advice")).toBeTruthy();
    expect(within(card).getAllByText("Reportable").length).toBeGreaterThan(0);
    expect(within(card).getByText("Authority: FINMA")).toBeTruthy();
    expect(within(card).getByText("KNOTS suggests the duty applies.")).toBeTruthy();
    expect(within(card).getAllByText("Successful or partly successful attack.").length).toBe(2);

    const evidence = within(card).getByRole("list", { name: "Evidence" });
    const link = within(evidence).getByRole("link", { name: "C2 connection" });
    expect(decodeURIComponent(link.getAttribute("href") ?? "")).toBe("/entities/ip:203.0.113.47");

    /** The caller's own decision shows their display name (the fixture's /me is rkeller). */
    const decided = await within(card).findByText(/Decided by R\. Keller/);
    expect(decided.querySelector("time")?.getAttribute("dateTime")).toBe("2026-10-27T08:05:00Z");
    expect(within(card).getByText("Credential stealer reached C2.")).toBeTruthy();
  });

  it("lets a person record the decision, prefilled from the suggestion", async () => {
    serveObligations([pending()]);
    let body: unknown;
    server.use(
      http.put(apiUrl(`${BASE}/assessment`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(operations.decideReportingAssessment?.response as JsonBodyType);
      }),
    );
    const { card, user } = await renderCard();
    expect(within(card).getByText("Assessment pending")).toBeTruthy();
    expect(within(card).getByText("Not decided yet. A person must decide.")).toBeTruthy();

    await user.click(within(card).getByRole("button", { name: "Record decision" }));
    expect(within(card).getByRole("radio", { name: "Yes, reportable" })).toHaveProperty(
      "checked",
      true,
    );
    expect(
      within(card).getByRole("checkbox", { name: "Successful or partly successful attack." }),
    ).toHaveProperty("checked", true);

    await user.click(within(card).getByRole("button", { name: "Save decision" }));
    expect(within(card).getByRole("alert").textContent).toBe("Enter a rationale for the decision.");
    expect(body).toBeUndefined();

    await user.type(within(card).getByRole("textbox", { name: "Rationale" }), "C2 reached.");
    await user.click(within(card).getByRole("button", { name: "Save decision" }));
    expect(await within(card).findByText("Decision saved.")).toBeTruthy();
    expect(body).toEqual({ applies: true, criteriaMet: ["material"], rationale: "C2 reached." });
    expect(within(card).getByText("Credential stealer reached C2.")).toBeTruthy();
  });

  it("drops criteria when the duty does not apply", async () => {
    serveObligations([pending()]);
    let body: unknown;
    server.use(
      http.put(apiUrl(`${BASE}/assessment`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(operations.decideReportingAssessment?.response as JsonBodyType);
      }),
    );
    const { card, user } = await renderCard();
    await user.click(within(card).getByRole("button", { name: "Record decision" }));
    await user.click(within(card).getByRole("radio", { name: "No, not reportable" }));
    expect(within(card).queryByRole("checkbox")).toBeNull();
    await user.type(within(card).getByRole("textbox", { name: "Rationale" }), "Contained early.");
    await user.click(within(card).getByRole("button", { name: "Save decision" }));
    await within(card).findByText("Decision saved.");
    expect(body).toEqual({ applies: false, criteriaMet: [], rationale: "Contained early." });
  });

  it("hides draft and submission while the assessment is pending", async () => {
    serveObligations([pending()]);
    const { card } = await renderCard();
    expect(within(card).queryByRole("button", { name: "Generate draft" })).toBeNull();
    expect(within(card).queryByRole("button", { name: "Mark as submitted" })).toBeNull();
  });
});

describe("reporting card: deadlines", () => {
  it("shows every deadline as the API minute, with countdown or met time", async () => {
    const { card } = await renderCard();
    const items = within(card)
      .getAllByRole("listitem")
      .filter((li) => li.dataset.rule !== undefined);
    expect(items.map((li) => li.dataset.rule)).toEqual(["initial", "full"]);

    const [initial, full] = items as [HTMLElement, HTMLElement];
    expect(within(initial).getByText("Initial report")).toBeTruthy();
    const initialTimes = initial.querySelectorAll("time");
    expect(initialTimes[0]?.getAttribute("dateTime")).toBe("2026-10-28T07:42:00Z");
    expect(initialTimes[0]?.textContent).toBe(formatDateTime("2026-10-28T07:42:00Z", "en"));
    expect(initialTimes[1]?.getAttribute("dateTime")).toBe("2026-10-27T09:30:00Z");
    expect(within(initial).queryByTestId("countdown")).toBeNull();

    const fullTime = full.querySelector("time");
    expect(fullTime?.getAttribute("dateTime")).toBe("2026-10-30T07:42:00Z");
    expect(fullTime?.textContent).toBe(formatDateTime("2026-10-30T07:42:00Z", "en"));
    expect(within(full).getByTestId("countdown").textContent).toBe("2 h 42 min left");
  });

  it("explains a clock whose anchor is not known yet", async () => {
    const o = fixture();
    serveObligations([
      { ...o, deadlines: [{ ruleId: "full", dueAt: null, metAt: null, kind: "statutory" }] },
    ]);
    const { card } = await renderCard();
    expect(within(card).getByText("Starts when its anchor is known")).toBeTruthy();
  });
});

describe("reporting card: draft and copy", () => {
  async function generate() {
    const rendered = await renderCard();
    const { card, user } = rendered;
    const generateButton = within(card).getByRole("button", { name: "Generate draft" });
    generateButton.focus();
    await user.keyboard("{Enter}");
    const text = within(card).getByRole("textbox", { name: "Draft text" }) as HTMLTextAreaElement;
    await vi.waitFor(() => expect(text.value).toBe("## Initial report\n\nIOC: 203.0.113.47"));
    return { ...rendered, text };
  }

  it("generates a draft for the first open report and lets the user edit it", async () => {
    let body: unknown;
    server.use(
      http.post(apiUrl(`${BASE}/drafts`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(operations.createReportDraft?.response as JsonBodyType);
      }),
    );
    const { card, user, text } = await generate();
    expect(body).toEqual({ ruleId: "full" });
    expect(
      within(card).getByText("Client identifying data was removed from the draft."),
    ).toBeTruthy();
    await user.type(text, "\nMeasures: device isolated.");
    expect(text.value).toContain("Measures: device isolated.");
  });

  it("copies the edited text to the clipboard", async () => {
    const { card, user, text } = await generate();
    await user.type(text, "!");
    await user.click(within(card).getByRole("button", { name: "Copy draft" }));
    expect(await within(card).findByText("Draft copied to the clipboard.")).toBeTruthy();
    expect(await navigator.clipboard.readText()).toBe("## Initial report\n\nIOC: 203.0.113.47!");
  });

  it("selects the text when the clipboard refuses", async () => {
    const { card, user, text } = await generate();
    const writeText = vi.fn(() => Promise.reject(new DOMException("denied", "NotAllowedError")));
    Object.defineProperty(window.navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });
    await user.click(within(card).getByRole("button", { name: "Copy draft" }));
    expect(
      await within(card).findByText(
        "Copying is not available. The text is selected: press Ctrl+C.",
      ),
    ).toBeTruthy();
    expect(writeText).toHaveBeenCalledOnce();
    expect(document.activeElement).toBe(text);
    expect(text.selectionStart).toBe(0);
    expect(text.selectionEnd).toBe(text.value.length);
  });

  it("selects the text when there is no clipboard API", async () => {
    const { card, user, text } = await generate();
    Object.defineProperty(window.navigator, "clipboard", { value: undefined, configurable: true });
    await user.click(within(card).getByRole("button", { name: "Copy draft" }));
    expect(
      await within(card).findByText(
        "Copying is not available. The text is selected: press Ctrl+C.",
      ),
    ).toBeTruthy();
    expect(document.activeElement).toBe(text);
    expect((text.selectionEnd ?? 0) - (text.selectionStart ?? 0)).toBe(text.value.length);
  });

  it("warns when the draft keeps client identifying data", async () => {
    server.use(
      http.post(apiUrl(`${BASE}/drafts`), () =>
        HttpResponse.json({ ruleId: "full", textMd: "Draft", cidRemoved: false }),
      ),
    );
    const { card, user } = await renderCard();
    await user.click(within(card).getByRole("button", { name: "Generate draft" }));
    expect(
      await within(card).findByText(
        "The draft contains client identifying data. Check before sharing.",
      ),
    ).toBeTruthy();
  });
});

describe("reporting card: mark as submitted", () => {
  it("records a submission with the authority reference and updates the clock", async () => {
    let body: unknown;
    const updated = fixture();
    updated.deadlines = [
      {
        ruleId: "initial",
        dueAt: "2026-10-28T07:42:00Z",
        metAt: "2026-10-27T09:30:00Z",
        kind: "statutory",
      },
      {
        ruleId: "full",
        dueAt: "2026-10-30T07:42:00Z",
        metAt: "2026-10-30T04:15:00Z",
        kind: "statutory",
      },
    ];
    updated.submissions = [
      ...(updated.submissions ?? []),
      {
        id: "1c8f5e2b-6d3a-4f9b-8ae4-2a3b4c5d6e7f",
        ruleId: "full",
        submittedAt: "2026-10-30T04:15:00Z",
        submittedBy: "rkeller",
        authorityReference: "FINMA-2026-10-0099",
      },
    ];
    server.use(
      http.post(apiUrl(`${BASE}/submissions`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(updated as JsonBodyType, { status: 201 });
      }),
    );
    const { card, user } = await renderCard();
    const form = within(card).getByRole("form", { name: "Mark as submitted" });
    expect(within(form).getByText(/KNOTS never submits to an authority/)).toBeTruthy();
    expect(
      (within(form).getByRole("combobox", { name: "Report" }) as HTMLSelectElement).value,
    ).toBe("full");

    fireEvent.change(within(form).getByLabelText("Submitted at"), {
      target: { value: "2026-10-30T05:15" },
    });
    await user.type(
      within(form).getByRole("textbox", { name: "Authority reference" }),
      "FINMA-2026-10-0099",
    );
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));

    expect(await within(card).findByText("Submission recorded.")).toBeTruthy();
    expect(body).toEqual({
      ruleId: "full",
      submittedAt: new Date("2026-10-30T05:15").toISOString(),
      authorityReference: "FINMA-2026-10-0099",
    });
    expect(within(card).getByText(/Full report: FINMA-2026-10-0099/)).toBeTruthy();
    const full = within(card)
      .getAllByRole("listitem")
      .find((li) => li.dataset.rule === "full") as HTMLElement;
    expect(within(full).queryByTestId("countdown")).toBeNull();
    expect(within(full).getByText("Met")).toBeTruthy();
  });

  it("requires the authority reference", async () => {
    let called = false;
    server.use(
      http.post(apiUrl(`${BASE}/submissions`), () => {
        called = true;
        return HttpResponse.json({}, { status: 201 });
      }),
    );
    const { card, user } = await renderCard();
    const form = within(card).getByRole("form", { name: "Mark as submitted" });
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(within(form).getByRole("alert").textContent).toBe(
      "Enter the submission time and the authority reference.",
    );
    expect(called).toBe(false);
  });

  it("explains a conflict", async () => {
    server.use(
      http.post(apiUrl(`${BASE}/submissions`), () =>
        HttpResponse.json({ code: "conflict", message: "exists" }, { status: 409 }),
      ),
    );
    const { card, user } = await renderCard();
    const form = within(card).getByRole("form", { name: "Mark as submitted" });
    await user.type(within(form).getByRole("textbox", { name: "Authority reference" }), "X-1");
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(await within(form).findByText("This submission is already recorded.")).toBeTruthy();
  });
});

describe("reporting card: states", () => {
  it("says when no regime applies", async () => {
    serveObligations([]);
    await renderApp(`/card-host/${TICKET}`, {
      featureModules: { "../cardhost/routes.tsx": { routes: hostRoutes } },
    });
    expect(
      await screen.findByText("No reporting regime applies to this work item type."),
    ).toBeTruthy();
  });

  it("shows an error with retry", async () => {
    server.use(
      http.get(apiUrl("/tickets/:ticketId/reporting"), () =>
        HttpResponse.json({ code: "unavailable", message: "x" }, { status: 503 }),
      ),
    );
    await renderApp(`/card-host/${TICKET}`, {
      featureModules: { "../cardhost/routes.tsx": { routes: hostRoutes } },
    });
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("button", { name: "Try again" })).toBeTruthy();
  });

  it.each([403, 404])(
    "says it is not for the caller's role on %i, without an alert",
    async (status) => {
      server.use(
        http.get(apiUrl("/tickets/:ticketId/reporting"), () =>
          HttpResponse.json({ code: "forbidden", message: "x" }, { status }),
        ),
      );
      await renderApp(`/card-host/${TICKET}`, {
        featureModules: { "../cardhost/routes.tsx": { routes: hostRoutes } },
      });
      expect(await screen.findByText("Not available for your role.")).toBeTruthy();
      expect(screen.queryByRole("alert")).toBeNull();
    },
  );
});

const compactRoutes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: "/card-host/$ticketId",
    component: function Host() {
      return <ReportingCard ticketId={TICKET} compact />;
    },
  }),
];

describe("reporting card: compact (ticket rail)", () => {
  it("shows one row per regime and opens the details on demand", async () => {
    serveObligations([pending()]);
    const { user } = await renderApp(`/card-host/${TICKET}`, {
      featureModules: { "../cardhost/routes.tsx": { routes: compactRoutes } },
    });
    const card = await screen.findByRole("region", { name: "Reporting duty" });
    const article = await within(card).findByRole("article", { name: /FINMA/ });
    expect(article.textContent).toContain("Assessment pending");
    expect(within(article).getAllByTestId("countdown").length).toBeGreaterThan(0);
    const decisionFormBeforeShowDetails = within(article).queryByRole("button", {
      name: /Record decision/,
    });
    expect(decisionFormBeforeShowDetails).toBeNull();
    const toggle = within(article).getByRole("button", { name: "Show details" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    await user.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(within(article).getByRole("button", { name: /Record decision/ })).toBeTruthy();
    expect(within(article).getByRole("button", { name: "Hide details" })).toBe(toggle);
  });
});

describe("reporting card: legal deadlines and bank targets (ADR 0028 PD5)", () => {
  function breachLike(): Obligation {
    const o = fixture();
    return {
      ...o,
      deadlines: [
        { ruleId: "initial", dueAt: "2026-10-30T04:00:00Z", metAt: null, kind: "statutory" },
        { ruleId: "full", dueAt: "2026-10-31T07:42:00Z", metAt: null, kind: "target" },
      ],
      submissions: [],
    };
  }

  it("labels a legal deadline and a bank target differently", async () => {
    serveObligations([breachLike()]);
    const { card } = await renderCard();
    const rows = within(card)
      .getAllByRole("listitem")
      .filter((li) => li.hasAttribute("data-rule"));
    const initial = rows.find((li) => li.getAttribute("data-rule") === "initial") as HTMLElement;
    const full = rows.find((li) => li.getAttribute("data-rule") === "full") as HTMLElement;
    expect(within(initial).getByText("Legal deadline")).toBeTruthy();
    expect(within(initial).queryByText("Bank target")).toBeNull();
    expect(within(full).getByText("Bank target")).toBeTruthy();
    expect(within(full).queryByText("Legal deadline")).toBeNull();
  });

  it("asks for the reasons for the delay after a passed legal deadline, and sends them", async () => {
    serveObligations([breachLike()]);
    let body: unknown;
    server.use(
      http.post(apiUrl(`${BASE}/submissions`), async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(breachLike() as JsonBodyType, { status: 201 });
      }),
    );
    const { card, user } = await renderCard();
    const form = within(card).getByRole("form", { name: "Mark as submitted" });
    fireEvent.change(within(form).getByRole("combobox", { name: "Report" }), {
      target: { value: "initial" },
    });
    /** The clock is frozen at 05:00Z; "now" is after the legal deadline of 04:00Z. */
    const reason = within(form).getByLabelText("Reasons for the delay");
    await user.type(within(form).getByRole("textbox", { name: "Authority reference" }), "REF-1");
    await user.type(reason, "The processor reported late.");
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(await within(card).findByText("Submission recorded.")).toBeTruthy();
    expect(body).toMatchObject({ ruleId: "initial", delayReason: "The processor reported late." });
  });

  it("a bank target that passed asks for no reason", async () => {
    const late = breachLike();
    late.deadlines = [
      { ruleId: "full", dueAt: "2026-10-30T04:00:00Z", metAt: null, kind: "target" },
    ];
    serveObligations([late]);
    const { card } = await renderCard();
    const form = within(card).getByRole("form", { name: "Mark as submitted" });
    fireEvent.change(within(form).getByRole("combobox", { name: "Report" }), {
      target: { value: "full" },
    });
    expect(within(form).queryByLabelText("Reasons for the delay")).toBeNull();
  });
});

describe("reporting card: the reasons for the delay, for every regime (AN-051)", () => {
  /** FINMA's initial report, a legal deadline: the server's rule for every regime. */
  function finma(dueAt: string): Obligation {
    return {
      ...fixture(),
      deadlines: [{ ruleId: "initial", dueAt, metAt: null, kind: "statutory" }],
      submissions: [],
    };
  }

  async function openForm(list: Obligation[]) {
    serveObligations(list);
    const rendered = await renderCard();
    const form = within(rendered.card).getByRole("form", { name: "Mark as submitted" });
    fireEvent.change(within(form).getByRole("combobox", { name: "Report" }), {
      target: { value: "initial" },
    });
    await rendered.user.type(
      within(form).getByRole("textbox", { name: "Authority reference" }),
      "FINMA-REF-1",
    );
    return { ...rendered, form };
  }

  function recordBodies(answer: (n: number) => Response | Promise<Response>): unknown[] {
    const bodies: unknown[] = [];
    server.use(
      http.post(apiUrl(`${BASE}/submissions`), async ({ request }) => {
        bodies.push(await request.json());
        return answer(bodies.length);
      }),
    );
    return bodies;
  }

  it("requires the reason when the legal deadline has passed, and sends nothing without it", async () => {
    const bodies = recordBodies(() =>
      HttpResponse.json(finma("2026-10-30T04:00:00Z") as JsonBodyType, { status: 201 }),
    );
    const { form, user } = await openForm([finma("2026-10-30T04:00:00Z")]);
    const reason = within(form).getByLabelText("Reasons for the delay");
    expect(reason.hasAttribute("required")).toBe(true);
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(within(form).getByRole("alert").textContent).toBe(
      "The legal deadline has passed: give the reasons for the delay.",
    );
    await user.type(reason, "   ");
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(within(form).getByRole("alert").textContent).toBe(
      "The legal deadline has passed: give the reasons for the delay.",
    );
    expect(bodies).toEqual([]);
    await user.clear(reason);
    await user.type(reason, "  The criticality assessment took longer.  ");
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(await within(form).findByText("Submission recorded.")).toBeTruthy();
    expect(bodies).toEqual([
      expect.objectContaining({
        ruleId: "initial",
        delayReason: "The criticality assessment took longer.",
      }),
    ]);
  });

  it("decides from the time entered, not from this browser's clock", async () => {
    /** The browser's clock (05:00Z) is before the due time; the submission was later. */
    const { form } = await openForm([finma("2026-10-30T06:00:00Z")]);
    expect(within(form).queryByLabelText("Reasons for the delay")).toBeNull();
    fireEvent.change(within(form).getByLabelText("Submitted at"), {
      target: { value: toLocalInputValue(Date.parse("2026-10-30T06:01:00Z")) },
    });
    expect(within(form).getByLabelText("Reasons for the delay")).toBeTruthy();
    fireEvent.change(within(form).getByLabelText("Submitted at"), {
      target: { value: toLocalInputValue(Date.parse("2026-10-30T06:00:00Z")) },
    });
    const reasonFieldAtTheDueInstant = within(form).queryByLabelText("Reasons for the delay");
    expect(reasonFieldAtTheDueInstant).toBeNull();
  });

  it("keeps the field once the server asked, though the cached due time says on time", async () => {
    /** The cache says the deadline is still ahead; the server, which decides, says late. */
    const bodies = recordBodies((n) =>
      n === 1
        ? HttpResponse.json(
            {
              code: "validation_failed",
              message: "This legal deadline has passed: state the reasons for the delay",
              details: { field: "delayReason", reason: "delay_reason_required" },
            },
            { status: 422 },
          )
        : HttpResponse.json(finma("2026-10-30T09:00:00Z") as JsonBodyType, { status: 201 }),
    );
    const { form, user } = await openForm([finma("2026-10-30T09:00:00Z")]);
    expect(within(form).queryByLabelText("Reasons for the delay")).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    const reason = await within(form).findByLabelText("Reasons for the delay");
    expect(within(form).getByRole("alert").textContent).toBe(
      "The legal deadline has passed: give the reasons for the delay.",
    );
    await screen.findByRole("region", { name: "Reporting duty" });
    /** The refetched obligation still says on time: the field stays. */
    const reasonFieldAfterTheRefetch = within(form).getByLabelText("Reasons for the delay");
    expect(reasonFieldAfterTheRefetch).toBe(reason);
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(bodies).toHaveLength(1);
    await user.type(reason, "The authority's portal was down.");
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));
    expect(await within(form).findByText("Submission recorded.")).toBeTruthy();
    expect(bodies[1]).toMatchObject({
      ruleId: "initial",
      delayReason: "The authority's portal was down.",
    });
  });
});
