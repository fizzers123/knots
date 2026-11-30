import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { commentErrorKey } from "./ActivityFeed";
import { ApiError } from "../shell/api";
import { installFakeActivityApi, makeEntry } from "./test/fakeApi";
import { renderFeed } from "./test/harness";

const NOTE = makeEntry({
  kind: "system",
  actorId: "rkeller",
  via: "identity",
  textMd: "R. Keller ran Reset password and revoke sessions via Identity",
  createdAt: "2026-10-27T08:05:00Z",
});
const COMMENT = makeEntry({
  kind: "comment",
  actorId: "jmeier",
  textMd: "Rule #88 is wider than FW-REQ-31402, @rkeller please check.",
  createdAt: "2026-10-27T08:10:00Z",
});

async function feedList() {
  return screen.findByRole("list", { name: "Activity" });
}

describe("feed", () => {
  it("shows system notes as compact lines and comments as cards", async () => {
    installFakeActivityApi({ entries: [NOTE, COMMENT] });
    await renderFeed();
    const list = await feedList();
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    const [noteItem, commentItem] = items as [HTMLElement, HTMLElement];

    expect(noteItem).toHaveProperty("textContent", expect.stringContaining("R. Keller ran Reset"));
    expect(within(noteItem).queryByRole("article")).toBeNull();
    expect(within(noteItem).getByText("System note").className).toBe("visually-hidden");
    expect(noteItem.querySelector("time")?.getAttribute("datetime")).toBe(NOTE.createdAt);

    const card = within(commentItem).getByRole("article", { name: "Comment by @jmeier" });
    expect(within(card).getByText("@jmeier")).toBeInstanceOf(HTMLElement);
    const avatar = within(card).getByText("JM");
    expect(avatar.getAttribute("aria-hidden")).toBe("true");
    expect(card.querySelector("time")?.getAttribute("datetime")).toBe(COMMENT.createdAt);
  });

  it("renders the contract fixture (validated with zod) without server html as text", async () => {
    await renderFeed();
    const list = await feedList();
    expect(
      within(list).getByText("R. Keller ran Reset password and revoke sessions via Identity"),
    ).toBeInstanceOf(HTMLElement);
  });

  it("filters by all, comments and history through the API", async () => {
    const api = installFakeActivityApi({ entries: [NOTE, COMMENT] });
    const { user } = await renderFeed();
    await feedList();

    await user.click(screen.getByRole("radio", { name: "Comments only" }));
    await waitFor(() =>
      expect(
        within(screen.getByRole("list", { name: "Activity" })).getAllByRole("listitem"),
      ).toHaveLength(1),
    );
    expect(screen.getByRole("article", { name: "Comment by @jmeier" })).toBeInstanceOf(HTMLElement);

    await user.click(screen.getByRole("radio", { name: "History only" }));
    await waitFor(() => expect(screen.queryByRole("article")).toBeNull());
    expect(screen.getByText(/R\. Keller ran Reset/)).toBeInstanceOf(HTMLElement);

    expect(api.requests.map((r) => r.filter)).toEqual(["all", "comments", "history"]);
    expect(screen.getByRole("group", { name: "Show" })).toBeInstanceOf(HTMLElement);
  });

  it("shows an empty state per filter", async () => {
    installFakeActivityApi({ entries: [NOTE] });
    const { user } = await renderFeed();
    await feedList();
    await user.click(screen.getByRole("radio", { name: "Comments only" }));
    expect(await screen.findByText("No comments yet.")).toBeInstanceOf(HTMLElement);
  });

  it("loads older pages with the cursor", async () => {
    const entries = [1, 2, 3].map((n) => makeEntry({ kind: "comment", textMd: `comment ${n}` }));
    const api = installFakeActivityApi({ entries, pageSize: 2 });
    const { user } = await renderFeed();
    const list = await feedList();
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);

    await user.click(screen.getByRole("button", { name: "Show older activity" }));
    await screen.findByText("comment 3");
    expect(screen.queryByRole("button", { name: "Show older activity" })).toBeNull();
    expect(api.requests.map((r) => r.cursor)).toEqual([null, "2"]);
  });

  it("shows an error with retry and recovers", async () => {
    let fail = true;
    installFakeActivityApi({ entries: [COMMENT] });
    server.use(
      http.get(apiUrl("/tickets/:ticketId/activity"), () =>
        fail ? HttpResponse.json({ code: "internal", message: "x" }, { status: 500 }) : undefined,
      ),
    );
    const { user } = await renderFeed();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("The activity feed could not be loaded.");
    fail = false;
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await feedList()).toBeInstanceOf(HTMLElement);
  });

  it("treats a response that fails the schema as an error", async () => {
    server.use(
      http.get(apiUrl("/tickets/:ticketId/activity"), () =>
        HttpResponse.json({ items: [{ id: "not-a-uuid", kind: "comment" }] }),
      ),
    );
    await renderFeed();
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
  });

  it("marks edited comments and comments with client identifying data", async () => {
    installFakeActivityApi({
      entries: [
        makeEntry({ kind: "comment", editedAt: "2026-10-27T08:20:00Z", containsCid: true }),
      ],
    });
    await renderFeed();
    await feedList();
    expect(screen.getByText("edited").getAttribute("title")).toMatch(/^Edited /);
    expect(screen.getByText("Contains client identifying data")).toBeInstanceOf(HTMLElement);
  });
});

describe("reference links", () => {
  it("route ticket references and mentions inside the app", async () => {
    installFakeActivityApi({ entries: [COMMENT] });
    const { user, router } = await renderFeed();
    const card = await screen.findByRole("article");

    const ticket = within(card).getByRole("link", { name: "FW-REQ-31402" });
    expect(ticket.getAttribute("href")).toBe("/tickets/FW-REQ-31402");
    await user.click(ticket);
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/FW-REQ-31402"));
    expect(screen.getByTestId("ticket-title").textContent).toBe("FW-REQ-31402");

    await router.navigate({ to: "/tickets/SEC-INC-48213" });
    const mention = await screen.findByRole("link", { name: "@rkeller" });
    expect(mention.getAttribute("href")).toBe("/entities/user:rkeller");
    mention.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/entities/user:rkeller"));
  });

  it("leave modified clicks and external links to the browser", async () => {
    installFakeActivityApi({
      entries: [
        makeEntry({
          kind: "comment",
          html: '<p><a href="https://docs.example/runbook">runbook</a></p>',
        }),
      ],
    });
    const { user, router } = await renderFeed();
    const link = await screen.findByRole("link", { name: "runbook" });
    expect(link.getAttribute("rel")).toBe("noopener noreferrer nofollow");
    link.addEventListener("click", (event) => event.preventDefault());
    await user.click(link);
    expect(router.state.location.pathname).toBe("/tickets/SEC-INC-48213");
  });
});

describe("composer in the feed", () => {
  it("posts a comment, refreshes the feed and clears the field", async () => {
    const api = installFakeActivityApi({ entries: [NOTE] });
    const { user } = await renderFeed();
    await feedList();
    const field = screen.getByRole("textbox", { name: "Add a comment" });
    const send = screen.getByRole("button", { name: "Comment" });
    expect(send).toHaveProperty("disabled", true);

    await user.type(field, "Isolation confirmed. Next: **reset password**.");
    await user.click(send);

    const card = await screen.findByRole("article", { name: "Comment by @rkeller" });
    expect(card.querySelector("strong")?.textContent).toBe("reset password");
    expect(field).toHaveProperty("value", "");
    expect(
      within(screen.getByRole("form", { name: "Add a comment" })).getByRole("status").textContent,
    ).toBe("Comment added.");
    expect(api.entries.at(-1)?.textMd).toBe("Isolation confirmed. Next: **reset password**.");
  });

  it("sends with Ctrl+Enter", async () => {
    const api = installFakeActivityApi({ entries: [] });
    const { user } = await renderFeed();
    const field = await screen.findByRole("textbox", { name: "Add a comment" });
    await user.type(field, "Quick note");
    await user.keyboard("{Control>}{Enter}{/Control}");
    await screen.findByRole("article");
    expect(api.entries.map((entry) => entry.textMd)).toEqual(["Quick note"]);
  });

  it("does not send whitespace", async () => {
    const api = installFakeActivityApi({ entries: [] });
    const { user } = await renderFeed();
    const field = await screen.findByRole("textbox", { name: "Add a comment" });
    await user.type(field, "   ");
    await user.keyboard("{Control>}{Enter}{/Control}");
    expect(screen.getByRole("button", { name: "Comment" })).toHaveProperty("disabled", true);
    expect(api.entries).toEqual([]);
  });

  it("keeps the text and explains a rate limit", async () => {
    installFakeActivityApi({ entries: [], commentStatus: 429 });
    const { user } = await renderFeed();
    const field = await screen.findByRole("textbox", { name: "Add a comment" });
    await user.type(field, "Again");
    await user.click(screen.getByRole("button", { name: "Comment" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Too many comments");
    expect(field).toHaveProperty("value", "Again");
    expect(field.getAttribute("aria-describedby")).toContain(screen.getByRole("alert").id);
  });

  it("is hidden for readers who may not comment", async () => {
    installFakeActivityApi({ entries: [NOTE] });
    await renderFeed("SEC-INC-48213", { canComment: false });
    await feedList();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByRole("form")).toBeNull();
  });

  it("maps API errors to messages", () => {
    expect(commentErrorKey(new ApiError("http", 429, "rate_limited"))).toBe(
      "activity.composer.rateLimited",
    );
    expect(commentErrorKey(new ApiError("http", 403, "forbidden"))).toBe(
      "activity.composer.forbidden",
    );
    expect(commentErrorKey(new Error("x"))).toBe("activity.composer.error");
  });
});

describe("every ticket type", () => {
  it.each([
    "SEC-INC-48213",
    "SEC-HUN-10001",
    "FW-REQ-31402",
    "FW-RCT-20001",
    "ACC-JNR-40001",
    "SVC-REQ-50001",
  ])("uses the same feed and composer for %s", async (ticketId) => {
    const api = installFakeActivityApi({
      entries: [
        makeEntry({ kind: "system", ticketId, textMd: `Created as ${ticketId.slice(0, 6)}` }),
      ],
    });
    const { user } = await renderFeed(ticketId);
    expect(await screen.findByText(`Created as ${ticketId.slice(0, 6)}`)).toBeInstanceOf(
      HTMLElement,
    );
    await user.type(screen.getByRole("textbox", { name: "Add a comment" }), "Done");
    await user.keyboard("{Control>}{Enter}{/Control}");
    await screen.findByRole("article");
    expect(api.entries.at(-1)?.ticketId).toBe(ticketId);
  });
});

describe("accessibility", () => {
  it("names every control, keeps ids unique and has no positive tabindex", async () => {
    installFakeActivityApi({ entries: [NOTE, COMMENT] });
    await renderFeed();
    await feedList();
    const feed = screen.getByRole("region", { name: "Activity" });

    for (const control of within(feed).getAllByRole("button")) {
      expect(control.getAttribute("aria-label") ?? control.textContent?.trim()).toBeTruthy();
    }
    for (const field of feed.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
      "input, textarea",
    )) {
      expect(
        field.labels?.length || field.getAttribute("aria-label"),
        field.outerHTML,
      ).toBeTruthy();
    }
    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const element of feed.querySelectorAll(
      "[aria-labelledby],[aria-controls],[aria-describedby]",
    )) {
      for (const name of ["aria-labelledby", "aria-controls", "aria-describedby"]) {
        for (const id of element.getAttribute(name)?.split(" ").filter(Boolean) ?? []) {
          expect(document.getElementById(id), `${name}=${id}`).not.toBeNull();
        }
      }
    }
    expect(
      feed.querySelectorAll('[tabindex]:not([tabindex="0"]):not([tabindex="-1"])'),
    ).toHaveLength(0);
    expect(within(feed).getByRole("heading", { level: 2, name: "Activity" })).toBeInstanceOf(
      HTMLElement,
    );
    for (const svg of feed.querySelectorAll("svg")) {
      expect(svg.getAttribute("aria-hidden")).toBe("true");
    }
  });

  it("reaches filter, links, tabs, toolbar, field and send with Tab", async () => {
    installFakeActivityApi({ entries: [COMMENT] });
    const { user } = await renderFeed();
    await feedList();
    screen.getByRole("radio", { name: "All activity" }).focus();
    const stops: string[] = [];
    for (let i = 0; i < 5; i += 1) {
      await user.tab();
      const active = document.activeElement as HTMLElement;
      stops.push(
        active.getAttribute("aria-label") ?? active.getAttribute("role") ?? active.tagName,
      );
    }
    const twoLinksTheSelectedTabOneToolbarStopAndTheFieldWhileSendIsDisabled = [
      "A",
      "A",
      "tab",
      "Bold (Ctrl+B)",
      "TEXTAREA",
    ];
    expect(stops).toEqual(twoLinksTheSelectedTabOneToolbarStopAndTheFieldWhileSendIsDisabled);
  });
});
