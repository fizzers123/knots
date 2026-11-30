import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { captureRequest } from "../tags/test/fixtures";
import { contextEntities, huntErrorKey, huntRequest, validEntity } from "./hunts";
import { serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";
import type { Ticket } from "./types";
import { ApiError } from "../shell/api";

/**
 * The hunt section of a work item (LY-032) against MSW: only incident responders and L2
 * analysts on incidents and threat hunts see it; the form offers templates and window, no
 * SQL; the body is the template id and its typed parameters; results are entity ids, a
 * time and a count; refusals are explained by their reason.
 */
const TEMPLATES = [
  {
    templateId: "sign_ins_of_user",
    connectorId: "databricks-lakehouse",
    connectorVersion: 1,
    entityKind: "user",
  },
  {
    templateId: "proxy_hits_to_ip",
    connectorId: "databricks-lakehouse",
    connectorVersion: 1,
    entityKind: "ip",
  },
];
const RESULT = {
  id: "3c9d2e71-8a4b-4f6c-9d10-2b7e5a6c8f41",
  ticketId: TICKET_ID,
  connectorId: "databricks-lakehouse",
  connectorVersion: 1,
  templateId: "sign_ins_of_user",
  params: {
    entityId: "user:jmeier",
    since: "2026-05-10T00:00:00Z",
    until: "2026-11-06T00:00:00Z",
  },
  rows: [
    { entityIds: ["user:jmeier", "ip:198.51.100.10"], at: "2026-05-11T07:12:00Z", count: 212 },
  ],
  truncated: false,
  requestedBy: "rkeller",
  ranAt: "2026-11-06T09:14:00Z",
};

function serveHunts(hunts: unknown[] = []) {
  server.use(
    http.get(apiUrl(`/tickets/${TICKET_ID}/lakehouse-hunts/templates`), () =>
      HttpResponse.json(TEMPLATES),
    ),
    http.get(apiUrl(`/tickets/${TICKET_ID}/lakehouse-hunts`), () => HttpResponse.json(hunts)),
  );
}

async function openTicket(current: Ticket = ticket) {
  serveTicketStory({ ticket: current });
  const rendered = await renderApp(`/tickets/${current.id}`, { entityDrawer: false });
  await screen.findByRole("heading", { level: 1, name: current.title });
  return rendered;
}

describe("the hunt section", { timeout: 20_000 }, () => {
  it("runs a named template with typed parameters and shows ids, times and counts", async () => {
    serveMe(["analyst_l2"]);
    serveHunts();
    const run = captureRequest("post", `/tickets/${TICKET_ID}/lakehouse-hunts`, 201, () => RESULT);
    const { user } = await openTicket();
    const section = (await screen.findByRole("heading", { name: "Lakehouse hunts" })).closest(
      "section",
    ) as HTMLElement;
    const template = await within(section).findByRole("combobox", { name: "Template" });
    expect(
      within(template)
        .getAllByRole("option")
        .map((o) => o.textContent),
    ).toEqual(["Sign-ins of a user", "Proxy hits to an address"]);
    expect(within(section).queryByRole("textbox", { name: /sql|statement/i })).toBeNull();
    await user.type(within(section).getByRole("combobox", { name: "User" }), "user:jmeier");
    await user.click(within(section).getByRole("button", { name: "Run hunt" }));
    await waitFor(() => expect(run.bodies).toHaveLength(1));
    const body = run.bodies[0] as {
      templateId: string;
      connectorId: string;
      params: { entityId: string; since: string; until: string };
    };
    expect(Object.keys(body).sort()).toEqual(["connectorId", "params", "templateId"]);
    expect(body.templateId).toBe("sign_ins_of_user");
    expect(body.params.entityId).toBe("user:jmeier");
    const days = (Date.parse(body.params.until) - Date.parse(body.params.since)) / 86_400_000;
    expect(Math.round(days)).toBe(180);
    await within(section).findByText("Hunt done: 1 row.");
  });

  it("lists the hunts already run with their rows", async () => {
    serveMe(["incident_responder"]);
    serveHunts([RESULT]);
    await openTicket();
    const list = await screen.findByRole("list", { name: `Hunts of ${TICKET_ID}` });
    await within(list).findByText("212");
    expect(within(list).getByText("ip:198.51.100.10")).toBeTruthy();
    expect(within(list).getByRole("region", { name: "1 row" })).toBeTruthy();
  });

  it("is not shown to other roles or on other work items", async () => {
    serveMe(["analyst_l1"]);
    serveHunts();
    await openTicket();
    await screen.findByRole("tab", { name: /Endpoint/ });
    expect(screen.queryByRole("heading", { name: "Lakehouse hunts" })).toBeNull();
  });

  it("checks the entity's kind before sending and explains a refusal", async () => {
    serveMe(["analyst_l2"]);
    serveHunts();
    server.use(
      http.post(apiUrl(`/tickets/${TICKET_ID}/lakehouse-hunts`), () =>
        HttpResponse.json(
          {
            code: "connector_unavailable",
            message: "x",
            details: { reason: "connector_unavailable" },
          },
          { status: 503 },
        ),
      ),
    );
    const { user } = await openTicket();
    const section = (await screen.findByRole("heading", { name: "Lakehouse hunts" })).closest(
      "section",
    ) as HTMLElement;
    const entity = await within(section).findByRole("combobox", { name: "User" });
    await user.type(entity, "ip:203.0.113.47");
    await user.click(within(section).getByRole("button", { name: "Run hunt" }));
    await within(section).findByText(/Enter an entity id of the kind User/);
    await user.clear(entity);
    await user.type(entity, "user:jmeier");
    await user.click(within(section).getByRole("button", { name: "Run hunt" }));
    await within(section).findByText(/The lakehouse did not answer/);
  });
});

describe("hunt helpers", () => {
  it("builds a request the contract accepts and refuses one it does not", () => {
    const template = TEMPLATES[0] as (typeof TEMPLATES)[number] & { entityKind: "user" };
    const body = huntRequest(template, "user:jmeier", 30, Date.parse("2026-11-06T00:00:00Z"));
    expect(body.params.since).toBe("2026-10-07T00:00:00.000Z");
    expect(() => huntRequest(template, "no entity", 30, Date.now())).toThrow();
  });

  it("finds entities of one kind in the context and validates the kind", () => {
    const sections = [
      {
        kind: "endpoint",
        status: "ok",
        data: { users: [{ id: "user:jmeier" }, { ip: "ip:203.0.113.47" }], note: "user: x" },
      },
    ];
    expect(contextEntities(sections as never, "user")).toEqual(["user:jmeier"]);
    expect(validEntity("user:jmeier", "user")).toBe(true);
    expect(validEntity("ip:203.0.113.47", "user")).toBe(false);
  });

  it("maps refusals to catalog keys", () => {
    expect(huntErrorKey(new ApiError("http", 409, "conflict", "entity_kind_mismatch"))).toBe(
      "ticket.hunt.error.entity_kind_mismatch",
    );
    expect(huntErrorKey(new ApiError("http", 429, "rate_limited"))).toBe(
      "ticket.hunt.error.rate_limited",
    );
    expect(huntErrorKey(new Error("x"))).toBe("ticket.hunt.error.failed");
  });
});
