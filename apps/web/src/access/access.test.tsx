import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { AccessCard, ConnectControl, RailAccess } from "./index";
import { makeSession, renderAccess } from "./test/renderAccess";

const TICKET = "SEC-INC-48213";
const TARGET = { entityId: "device:fs-zh01", label: "FS-ZH01" };
const LIST = apiUrl("/tickets/:ticketId/access-sessions");

const STEP_UP_BODY = {
  code: "step_up_required",
  message: "A recent step-up is required.",
  details: { stepUpUrl: "/api/v1/auth/step-up", maxAgeSeconds: 300 },
};

/** Serves `responses` in order for the list call, repeating the last one. */
function listSequence(...responses: unknown[][]) {
  let call = 0;
  server.use(
    http.get(LIST, () => {
      const body = responses[Math.min(call, responses.length - 1)];
      call += 1;
      return HttpResponse.json(body);
    }),
  );
}

/** The status badge of a session article. */
function statusOf(article: HTMLElement | undefined): string | null | undefined {
  return article?.querySelector('[aria-live="polite"]')?.textContent;
}

function countPosts(path: string) {
  const calls: unknown[] = [];
  server.events.on("request:start", ({ request }) => {
    if (request.method === "POST" && new URL(request.url).pathname.endsWith(path)) {
      calls.push(request.url);
    }
  });
  return calls;
}

describe("Connect and step-up", () => {
  it("shows the step-up prompt and does not activate the role", async () => {
    listSequence([]);
    const posts = countPosts("/access-sessions");
    server.use(http.post(LIST, () => HttpResponse.json(STEP_UP_BODY, { status: 401 })));
    const { user } = renderAccess(<ConnectControl ticketId={TICKET} target={TARGET} />);

    const connect = await screen.findByRole("button", { name: "Connect to FS-ZH01" });
    await waitFor(() => expect((connect as HTMLButtonElement).disabled).toBe(false));
    await user.tab();
    expect(document.activeElement).toBe(connect);
    await user.keyboard("{Enter}");

    const prompt = await screen.findByRole("group", { name: "Confirm with MFA" });
    const verify = within(prompt).getByRole("link", { name: "Verify with MFA" });
    expect(document.activeElement).toBe(verify);
    expect(verify.getAttribute("href")).toBe("/api/v1/auth/step-up?returnTo=%2F");
    expect(prompt.textContent).toContain("No role has been activated");

    const steps = screen.getByRole("list", { name: "Connection steps for FS-ZH01" });
    const items = within(steps).getAllByRole("listitem");
    expect(items[1]?.textContent).toContain("Step-up MFA (action needed)");
    expect(items[1]?.getAttribute("aria-current")).toBe("step");
    expect(items[3]?.textContent).toContain("Activate role in PAM (not started)");
    expect(screen.queryByRole("article")).toBeNull();
    expect(screen.queryByRole("timer")).toBeNull();
    expect(posts).toHaveLength(1);

    await user.click(within(prompt).getByRole("button", { name: "Cancel" }));
    expect(await screen.findByRole("button", { name: "Connect to FS-ZH01" })).toBeTruthy();
    expect(posts).toHaveLength(1);
  });

  it("shows live step progress until the session is active", async () => {
    const activating = makeSession({ status: "activating", startedAt: null, expiresAt: null });
    const active = makeSession();
    listSequence([], [activating], [activating], [active]);
    server.use(http.post(LIST, () => HttpResponse.json(activating, { status: 201 })));
    const { user } = renderAccess(<ConnectControl ticketId={TICKET} target={TARGET} />);

    const connect = await screen.findByRole("button", { name: "Connect to FS-ZH01" });
    await waitFor(() => expect((connect as HTMLButtonElement).disabled).toBe(false));
    await user.click(connect);

    const session = await screen.findByRole("article", { name: "Access session to FS-ZH01" });
    expect(within(session).getByText("Activating")).toBeTruthy();
    expect(session.textContent).toContain("Activate role server-admin in cyberark (in progress)");

    expect(await within(session).findByText("Active")).toBeTruthy();
    expect(session.textContent).toContain("Session open and recorded (done)");
    expect(within(session).getByRole("timer", { name: "Time remaining" }).textContent).toMatch(
      /^(49|50):\d\d$/,
    );
    expect(session.textContent).toContain("psm-rec-20261027-0001");
  });

  it("reports a conflict without starting a session", async () => {
    listSequence([]);
    server.use(
      http.post(LIST, () =>
        HttpResponse.json({ code: "conflict", message: "Already running" }, { status: 409 }),
      ),
    );
    const { user } = renderAccess(<ConnectControl ticketId={TICKET} target={TARGET} />);
    const connect = await screen.findByRole("button", { name: "Connect to FS-ZH01" });
    await waitFor(() => expect((connect as HTMLButtonElement).disabled).toBe(false));
    await user.click(connect);
    expect((await screen.findByRole("alert")).textContent).toContain(
      "already running or not allowed",
    );
    expect(screen.queryByText("Already running")).toBeNull();
  });
});

describe("Access card on the ticket", () => {
  it("updates the session to ended when the ticket is resolved, without reload", async () => {
    const active = makeSession();
    const ended = makeSession({
      status: "ended",
      endedAt: new Date().toISOString(),
      endReason: "ticket_resolved",
    });
    listSequence([active], [active], [ended]);
    renderAccess(<AccessCard ticketId={TICKET} targets={[TARGET]} />);

    const card = await screen.findByRole("region", { name: "Privileged access" });
    const session = await within(card).findByRole("article", { name: "Access session to FS-ZH01" });
    expect(within(session).getByText("Active")).toBeTruthy();
    expect(within(card).queryByRole("button", { name: "Connect to FS-ZH01" })).toBeNull();

    await waitFor(() => expect(statusOf(session)).toBe("Ended"));
    expect(session.textContent).toContain("Work item resolved");
    expect(within(session).queryByRole("timer")).toBeNull();
    expect(within(session).queryByRole("button", { name: /End session/ })).toBeNull();
    expect(session.textContent).toContain("psm-rec-20261027-0001");
    const connectOnTheResolvedTicket = within(card).queryByRole("button", {
      name: "Connect to FS-ZH01",
    });
    expect(connectOnTheResolvedTicket).toBeNull();
  });

  it("lists sessions newest first with recording references", async () => {
    const older = makeSession({
      id: "11111111-1111-4111-8111-111111111111",
      targetEntityId: "device:laptop-zh-0412",
      method: "edr_live_response",
      status: "ended",
      startedAt: "2026-10-27T07:50:00Z",
      expiresAt: "2026-10-27T08:20:00Z",
      endedAt: "2026-10-27T08:00:00Z",
      endReason: "user_ended",
      recordingRef: null,
    });
    listSequence([older, makeSession()]);
    renderAccess(<AccessCard ticketId={TICKET} targets={[TARGET]} />);
    const items = await screen.findAllByRole("article");
    expect(items.map((item) => item.getAttribute("aria-label"))).toEqual([
      "Access session to FS-ZH01",
      "Access session to laptop-zh-0412",
    ]);
    expect(items[1]?.textContent).toContain("EDR live response");
    expect(items[1]?.textContent).toContain("Ended by user");
    expect(items[1]?.textContent).toContain("No recording");
    expect(items[0]?.textContent).toContain("psm-rec-20261027-0001");
  });

  it("shows an empty state and a Connect button per target", async () => {
    listSequence([]);
    renderAccess(<AccessCard ticketId={TICKET} targets={[TARGET]} />);
    expect(await screen.findByText("No access sessions on this work item yet.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Connect to FS-ZH01" })).toBeTruthy();
  });

  it("shows an error when the sessions cannot be loaded", async () => {
    server.use(
      http.get(LIST, () => HttpResponse.json({ code: "internal", message: "x" }, { status: 500 })),
    );
    renderAccess(<AccessCard ticketId={TICKET} />);
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
  });

  it("says the sessions are not for the caller's role on a 403, without an alert", async () => {
    server.use(
      http.get(LIST, () => HttpResponse.json({ code: "forbidden", message: "x" }, { status: 403 })),
    );
    renderAccess(<AccessCard ticketId={TICKET} />);
    expect(await screen.findByText("Not available for your role.")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("Extend and end", () => {
  it("extends by the chosen minutes and ends the session", async () => {
    const active = makeSession();
    const extended = makeSession({
      expiresAt: new Date(Date.now() + 80 * 60_000).toISOString(),
    });
    let current = active;
    server.use(http.get(LIST, () => HttpResponse.json([current])));
    let extendBody: unknown;
    server.use(
      http.post(apiUrl("/access-sessions/:sessionId/extend"), async ({ request }) => {
        extendBody = await request.json();
        current = extended;
        return HttpResponse.json(extended);
      }),
      http.post(apiUrl("/access-sessions/:sessionId/end"), () => {
        current = makeSession({
          status: "ended",
          endedAt: new Date().toISOString(),
          endReason: "user_ended",
        });
        return HttpResponse.json(current);
      }),
    );
    const { user } = renderAccess(<ConnectControl ticketId={TICKET} target={TARGET} />);

    const select = await screen.findByRole("combobox", { name: "Extend by" });
    await user.selectOptions(select, "30 min");
    await user.click(screen.getByRole("button", { name: "Extend" }));
    await waitFor(() => expect(extendBody).toEqual({ minutes: 30 }));
    await waitFor(() => expect(screen.getByRole("timer").textContent).toMatch(/^1:(19|20):\d\d$/));

    await user.click(screen.getByRole("button", { name: "End session to FS-ZH01" }));
    await waitFor(() => expect(statusOf(screen.getByRole("article"))).toBe("Ended"));
    expect(screen.getByRole("article").textContent).toContain("Ended by user");
    expect(screen.getByRole("button", { name: "Connect to FS-ZH01 again" })).toBeTruthy();
  });

  it("asks for step-up before extending and leaves the session unchanged", async () => {
    listSequence([makeSession()]);
    server.use(
      http.post(apiUrl("/access-sessions/:sessionId/extend"), () =>
        HttpResponse.json(STEP_UP_BODY, { status: 401 }),
      ),
    );
    const { user } = renderAccess(<ConnectControl ticketId={TICKET} target={TARGET} />);
    await user.click(await screen.findByRole("button", { name: "Extend" }));
    const prompt = await screen.findByRole("group", { name: "Confirm with MFA" });
    expect(prompt.textContent).toContain("The session was not changed.");
    expect(screen.getByText("Active")).toBeTruthy();
  });

  it("hides extension when the 4 hour maximum is reached", async () => {
    const start = Date.now() - 200 * 60_000;
    listSequence([
      makeSession({
        startedAt: new Date(start).toISOString(),
        expiresAt: new Date(start + 240 * 60_000).toISOString(),
      }),
    ]);
    renderAccess(<ConnectControl ticketId={TICKET} target={TARGET} />);
    expect(await screen.findByText("The 4 hour maximum is reached.")).toBeTruthy();
    expect(screen.queryByRole("combobox")).toBeNull();
  });
});

describe("Rail", () => {
  it("shows a compact control per target", async () => {
    listSequence([makeSession()]);
    renderAccess(
      <RailAccess
        ticketId={TICKET}
        targets={[TARGET, { entityId: "device:laptop-zh-0412", label: "LAPTOP-ZH-0412" }]}
      />,
    );
    const rail = await screen.findByRole("region", { name: "Access" });
    expect(await within(rail).findByRole("timer")).toBeTruthy();
    expect(rail.querySelector("dl")).toBeNull();
    expect(within(rail).getByRole("button", { name: "Connect to LAPTOP-ZH-0412" })).toBeTruthy();
  });
});

describe("i18n and accessibility", () => {
  it("renders only catalog text or API data, with named controls and unique ids", async () => {
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    listSequence([makeSession()]);
    renderAccess(
      <>
        <AccessCard ticketId={TICKET} targets={[TARGET]} />
        <RailAccess ticketId={TICKET} targets={[TARGET]} />
      </>,
      { catalogs: marked },
    );
    await screen.findAllByRole("timer");

    const apiData = new Set([
      "FS-ZH01",
      "adm-rkeller",
      "server-admin",
      "cyberark",
      "psm-rec-20261027-0001",
    ]);
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const offenders: string[] = [];
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      if (node.parentElement?.closest('[aria-hidden="true"]')) continue;
      const isTime = /^[\d:]+$/.test(text) || /\d{1,2}\/\d{1,2}\/\d{2}/.test(text);
      const isPunctuation = /^[()]*$/.test(text);
      if (text !== "" && !text.includes("⟦") && !apiData.has(text) && !isTime && !isPunctuation) {
        offenders.push(text);
      }
    }
    expect(offenders).toEqual([]);

    for (const role of ["button", "combobox", "link", "region", "article", "timer"] as const) {
      const all = screen.queryAllByRole(role);
      expect(screen.queryAllByRole(role, { name: /\S/ }), role).toHaveLength(all.length);
    }
    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});
