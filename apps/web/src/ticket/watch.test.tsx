import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";
import type { Ticket } from "./types";
import { watchOffer } from "./WatchButton";

/**
 * Watch and Stop watching in the ticket header (KN-011, AN-063): Watch only where the API
 * says the caller may watch (`mayWatch`; a DPO reading an incident only as their breach's
 * parent gets 403 `breach_parent_read_only`, internal audit has no `ticket.watch`), Stop
 * watching for every watcher, and each change through the API.
 */
const PATH = `/tickets/${TICKET_ID}`;

async function openTicket(current: Ticket) {
  serveTicketStory({ ticket: current });
  const rendered = await renderApp(PATH);
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  return rendered;
}

function header() {
  return within(screen.getByRole("main"));
}

describe("what the header offers", () => {
  it("follows the API's flag and the caller's watch, and always offers a watcher to stop", () => {
    expect(watchOffer({ watching: false, mayWatch: true })).toBe("watch");
    expect(watchOffer({ watching: false, mayWatch: false })).toBeNull();
    const watcherWithoutTheWatchRule = { watching: true, mayWatch: false };
    expect(watchOffer(watcherWithoutTheWatchRule)).toBe("unwatch");
    expect(watchOffer({ watching: true, mayWatch: true })).toBe("unwatch");
  });
});

describe("the Watch button", () => {
  it("is not offered where the API refuses the watch (a breach's parent, read only)", async () => {
    let asked = 0;
    server.use(
      http.put(apiUrl(`/tickets/${TICKET_ID}/watch`), () => {
        asked += 1;
        return HttpResponse.json(
          {
            code: "forbidden",
            message: "Not permitted",
            details: { reason: "breach_parent_read_only" },
          },
          { status: 403 },
        );
      }),
    );
    await openTicket({ ...ticket, watching: false, mayWatch: false });
    expect(header().queryByRole("button", { name: "Watch" })).toBeNull();
    expect(header().queryByRole("button", { name: "Stop watching" })).toBeNull();
    expect(asked).toBe(0);
  });

  it("watches through the API, then offers Stop watching", async () => {
    const user = userEvent.setup();
    let watched = 0;
    server.use(
      http.put(apiUrl(`/tickets/${TICKET_ID}/watch`), () => {
        watched += 1;
        return HttpResponse.json({ ...ticket, watching: true, mayWatch: true });
      }),
    );
    await openTicket({ ...ticket, watching: false, mayWatch: true });
    await user.click(await header().findByRole("button", { name: "Watch" }));
    await waitFor(() => expect(watched).toBe(1));
    expect(await header().findByRole("button", { name: "Stop watching" })).toBeTruthy();
  });

  it("stops a watch even where a new one would be refused", async () => {
    const user = userEvent.setup();
    let stopped = 0;
    server.use(
      http.delete(apiUrl(`/tickets/${TICKET_ID}/watch`), () => {
        stopped += 1;
        return HttpResponse.json({ ...ticket, watching: false, mayWatch: false });
      }),
    );
    await openTicket({ ...ticket, watching: true, mayWatch: false });
    await user.click(await header().findByRole("button", { name: "Stop watching" }));
    await waitFor(() => expect(stopped).toBe(1));
    await waitFor(() => expect(header().queryByRole("button", { name: /watch/i })).toBeNull());
  });
});
