import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import {
  apiError,
  capture,
  markRequests,
  myRequest,
  requestedPaths,
  serveMe,
  SERVER_TEXT,
} from "./test/helpers";

const ID = "SEC-RPT-50120";

function entry(fields: Record<string, unknown>): Record<string, unknown> {
  return {
    ticketId: ID,
    kind: "comment",
    actorId: null,
    textMd: "",
    classification: "internal",
    containsCid: false,
    createdAt: "2026-10-27T07:35:00Z",
    ...fields,
  };
}

const INTERNAL_NOTE = "Internal: second click on the link, check EDR telemetry";

/** Fields the requester view must never show, even if an answer carried them. */
const INTERNAL_FIELDS = {
  assigneeId: "rkeller",
  assignmentGroupId: "soc-l1",
  priority: "high",
  classification: "confidential",
  descriptionMd: "Internal routing text",
};

/** A stray internal note: the UI must hide it even if the server sent it. */
const STRAY_INTERNAL_NOTE = entry({
  id: "3b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
  actorId: "rkeller",
  textMd: INTERNAL_NOTE,
  createdAt: "2026-10-27T07:37:00Z",
});

function serveDetail() {
  server.use(
    http.get(apiUrl(`/portal/requests/${ID}`), () =>
      HttpResponse.json({ ...myRequest({ state: "triage" }), ...INTERNAL_FIELDS }),
    ),
    http.get(apiUrl(`/tickets/${ID}/activity`), () =>
      HttpResponse.json({
        items: [
          entry({
            id: "0b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
            kind: "system",
            actorId: "rkeller",
            textMd: "R. Keller changed the state from new to triage",
            eventRef: "evt-2001",
            visibility: "internal",
            createdAt: "2026-10-27T07:33:00Z",
          }),
          entry({
            id: "1b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
            textMd: "We are looking into it.",
            html: "<p>We are looking into it.</p>",
            visibility: "requester",
            createdAt: "2026-10-27T07:34:00Z",
          }),
          entry({
            id: "2b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
            actorId: "jmeier",
            textMd: "Thank you. I did not enter my password.",
            visibility: "requester",
            createdAt: "2026-10-27T07:36:00Z",
          }),
          STRAY_INTERNAL_NOTE,
        ],
        nextCursor: null,
      }),
    ),
  );
}

/** Routes a requester page must never call: the full work item and everything internal. */
const INTERNAL_ROUTE = [
  /^\/tickets\/[^/]+$/,
  /^\/tickets\/[^/]+\/(context|services|children|watch|transitions|assignment|decision)/,
  /^\/entities\//,
  /^\/inventory\//,
  /^\/search/,
  /^\/signals/,
];

describe("the requester view of a request", { timeout: 20_000 }, () => {
  it("shows the replies meant for the requester and nothing internal", async () => {
    serveMe();
    serveDetail();
    const start = markRequests();
    await renderApp(`/portal/requests/${ID}`);
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 1, name: "Phishing mail reported by J. Meier" });
    expect(main.getByText("Being reviewed by the Security team")).toBeTruthy();
    expect(main.getByText(ID)).toBeTruthy();

    await main.findByText("We are looking into it.");
    expect(main.getByText(/^Security team, /)).toBeTruthy();
    expect(main.getByText(/^You, /)).toBeTruthy();
    expect(main.getByText("Thank you. I did not enter my password.")).toBeTruthy();
    expect(main.getByText("R. Keller changed the state from new to triage")).toBeTruthy();

    const text = screen.getByRole("main").textContent ?? "";
    expect(text).not.toContain(INTERNAL_NOTE);
    for (const hidden of ["soc-l1", "SOC L1", "rkeller", "confidential", "Internal routing text"]) {
      expect(text).not.toContain(hidden);
    }
    expect(main.queryByText(/priority/i)).toBeNull();
    expect(main.queryByText(/assignee/i)).toBeNull();

    const paths = requestedPaths(start);
    expect(paths).toContain(`/portal/requests/${ID}`);
    expect(paths).toContain(`/tickets/${ID}/activity`);
    for (const path of paths) {
      for (const internal of INTERNAL_ROUTE) expect(path).not.toMatch(internal);
    }
  });

  it("sends a reply with requester visibility and shows it was sent", async () => {
    serveMe();
    serveDetail();
    const bodies = capture(
      `/tickets/${ID}/comments`,
      201,
      entry({
        id: "4b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
        actorId: "jmeier",
        textMd: "The sender was external.",
        visibility: "requester",
      }),
    );
    const start = markRequests();
    const { user } = await renderApp(`/portal/requests/${ID}`);
    const box = await screen.findByLabelText("Your reply");
    await user.click(screen.getByRole("button", { name: "Send the reply" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Please enter a text.");
    expect(document.activeElement).toBe(box);
    expect(bodies).toHaveLength(0);

    await user.type(box, "The sender was external.");
    await user.click(screen.getByRole("button", { name: "Send the reply" }));
    expect((await screen.findByText("Your reply has been sent.")).getAttribute("role")).toBe(
      "status",
    );
    expect(bodies).toEqual([{ textMd: "The sender was external.", visibility: "requester" }]);
    expect((box as HTMLTextAreaElement).value).toBe("");
    for (const path of requestedPaths(start)) {
      for (const internal of INTERNAL_ROUTE) expect(path).not.toMatch(internal);
    }
  });

  it("maps a refused reply to a catalog message", async () => {
    serveMe();
    serveDetail();
    capture(`/tickets/${ID}/comments`, 429, apiError("rate_limited", { retryAfterSeconds: 30 }));
    const { user } = await renderApp(`/portal/requests/${ID}`);
    await user.type(await screen.findByLabelText("Your reply"), "Any news?");
    await user.click(screen.getByRole("button", { name: "Send the reply" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Too many requests in a short time. Please try again in 30 seconds.",
    );
    expect(document.body.textContent).not.toContain(SERVER_TEXT);
  });

  it("shows staff with a business role only the requester entries", async () => {
    serveMe({ id: "pfischer", displayName: "P. Fischer", roles: ["analyst_l1", "employee"] });
    serveDetail();
    await renderApp(`/portal/requests/${ID}`);
    const main = within(screen.getByRole("main"));
    await main.findByText("We are looking into it.");
    expect(main.queryByText("R. Keller changed the state from new to triage")).toBeNull();
    expect(screen.getByRole("main").textContent).not.toContain(INTERNAL_NOTE);
  });

  it("answers an item that is not the caller's with a catalog message", async () => {
    serveMe();
    server.use(
      http.get(apiUrl(`/portal/requests/${ID}`), () =>
        HttpResponse.json(apiError("not_found"), { status: 404 }),
      ),
    );
    const start = markRequests();
    await renderApp(`/portal/requests/${ID}`);
    expect((await screen.findByRole("alert")).textContent).toBe(
      "This request was not found, or it is not one of yours.",
    );
    expect(requestedPaths(start)).not.toContain(`/tickets/${ID}/activity`);
    expect(document.body.textContent).not.toContain(SERVER_TEXT);
  });

  it("never sends a malformed ID to the API", async () => {
    serveMe();
    const start = markRequests();
    await renderApp("/portal/requests/not-an-id");
    expect((await screen.findByRole("alert")).textContent).toBe(
      "This request was not found, or it is not one of yours.",
    );
    await waitFor(() => expect(requestedPaths(start)).toContain("/me"));
    expect(requestedPaths(start).some((path) => path.startsWith("/portal/requests/"))).toBe(false);
  });
});
