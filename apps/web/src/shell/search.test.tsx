import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createTranslator, appCatalogs } from "../i18n";
import { entityKindLabel, SEARCH_DEBOUNCE_MS, useDebounced } from "./GlobalSearch";
import type { SearchHit } from "./queries";
import { renderApp } from "./test/render";
import { apiUrl, server } from "./test/server";

const HITS: SearchHit[] = [
  { kind: "entity", id: "device:laptop-zh-0412", title: "LAPTOP-ZH-0412", subtitle: "Zurich" },
  { kind: "ticket", id: "SEC-INC-48213", title: "Malware contained on LAPTOP-ZH-0412" },
  { kind: "entity", id: "ip:203.0.113.47", title: "203.0.113.47" },
  { kind: "ticket", id: "FW-REQ-31402", title: "Finance SMB access", subtitle: null },
];

/** Serves `body` for /search and records every query string it receives. */
function serveSearch(body: unknown = HITS, status = 200) {
  const queries: URLSearchParams[] = [];
  server.use(
    http.get(apiUrl("/search"), ({ request }) => {
      queries.push(new URL(request.url).searchParams);
      return HttpResponse.json(body as never, { status });
    }),
  );
  return queries;
}

async function setup(body?: unknown, status?: number) {
  const queries = serveSearch(body, status);
  const rendered = await renderApp("/");
  const input = screen.getByRole("combobox", {
    name: "Search work items, devices, users and more",
  });
  return { ...rendered, input, queries };
}

const options = () => within(screen.getByRole("listbox")).getAllByRole("option");

describe("global search", () => {
  it("calls the search operation and groups tickets before entities", async () => {
    const { user, input, queries } = await setup();
    await user.type(input, "laptop");

    const listbox = await screen.findByRole("listbox", { name: "Search results" });
    expect(queries).toHaveLength(1);
    expect(queries[0]?.get("q")).toBe("laptop");
    expect(queries[0]?.get("limit")).toBe("20");

    const groups = within(listbox).getAllByRole("group");
    expect(groups.map((g) => g.getAttribute("aria-labelledby"))).toHaveLength(2);
    expect(within(listbox).getByRole("group", { name: "Work items" })).toBe(groups[0]);
    expect(within(listbox).getByRole("group", { name: "Devices, users and more" })).toBe(groups[1]);
    expect(options().map((o) => o.querySelector("span")?.textContent)).toEqual([
      "Malware contained on LAPTOP-ZH-0412",
      "Finance SMB access",
      "LAPTOP-ZH-0412",
      "203.0.113.47",
    ]);
    expect(options()[2]?.textContent).toContain("Device");
    expect(options()[2]?.textContent).toContain("Zurich");
    expect(options()[3]?.textContent).toContain("IP address");
    expect(input.getAttribute("aria-expanded")).toBe("true");
    expect(input.getAttribute("aria-controls")).toBe(listbox.id);
    expect(screen.getByText("4 results")).toBeTruthy();
  });

  it("debounces typing into a single request", async () => {
    const { user, input, queries } = await setup();
    await user.type(input, "SEC-INC");
    await screen.findByRole("listbox");
    expect(queries.map((q) => q.get("q"))).toEqual(["SEC-INC"]);
  });

  it("does not search below two characters (after trimming)", async () => {
    const { user, input, queries } = await setup();
    await user.type(input, "  a ");
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(queries).toHaveLength(0);
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(input.getAttribute("aria-expanded")).toBe("false");
  });

  it("limits the query to 200 characters", async () => {
    const { input } = await setup();
    expect(input.getAttribute("maxlength")).toBe("200");
  });

  it("moves through results with the arrow keys and wraps, focus staying in the field (aria-activedescendant)", async () => {
    const { user, input } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    expect(input.getAttribute("aria-activedescendant")).toBeNull();

    await user.keyboard("{ArrowDown}");
    expect(input.getAttribute("aria-activedescendant")).toBe(options()[0]?.id);
    expect(options()[0]?.getAttribute("aria-selected")).toBe("true");
    await user.keyboard("{ArrowDown}{ArrowDown}{ArrowDown}");
    expect(input.getAttribute("aria-activedescendant")).toBe(options()[3]?.id);
    await user.keyboard("{ArrowDown}");
    expect(input.getAttribute("aria-activedescendant")).toBe(options()[0]?.id);
    await user.keyboard("{ArrowUp}");
    expect(input.getAttribute("aria-activedescendant")).toBe(options()[3]?.id);
    expect(options().filter((o) => o.getAttribute("aria-selected") === "true")).toHaveLength(1);
    expect(document.activeElement).toBe(input);
  });

  it("opens the active ticket with Enter", async () => {
    const { user, input, router } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    await user.keyboard("{ArrowDown}{ArrowDown}{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/FW-REQ-31402"));
    expect((input as HTMLInputElement).value).toBe("");
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("opens an entity with its id encoded in the path", async () => {
    const { user, input, router } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    await user.keyboard("{ArrowUp}{ArrowUp}{Enter}");
    await waitFor(() =>
      expect(decodeURIComponent(router.state.location.pathname)).toBe(
        "/entities/device:laptop-zh-0412",
      ),
    );
  });

  it("opens the first result on Enter when none is active", async () => {
    const { user, input, router } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/SEC-INC-48213"));
  });

  it("opens a result on click", async () => {
    const { user, input, router } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    await user.click(screen.getByRole("option", { name: /203\.0\.113\.47/ }));
    await waitFor(() =>
      expect(decodeURIComponent(router.state.location.pathname)).toBe("/entities/ip:203.0.113.47"),
    );
  });

  it("closes with Escape, then clears with a second Escape", async () => {
    const { user, input } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect((input as HTMLInputElement).value).toBe("laptop");
    await user.keyboard("{Escape}");
    expect((input as HTMLInputElement).value).toBe("");
  });

  it("closes when focus leaves the search", async () => {
    const { user, input } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    await user.tab();
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("does nothing on Enter without results", async () => {
    const { user, input, router } = await setup([]);
    await user.type(input, "nothing here");
    expect(await screen.findAllByText("No results for “nothing here”.")).not.toHaveLength(0);
    expect(screen.queryByRole("listbox")).toBeNull();
    await user.keyboard("{ArrowDown}{Enter}");
    expect(router.state.location.pathname).toBe("/");
  });

  it("shows an error when the API fails", async () => {
    const { user, input, router } = await setup({ code: "unavailable", message: "x" }, 503);
    await user.type(input, "laptop");
    expect(await screen.findAllByText("Search is unavailable. Try again later.")).not.toHaveLength(
      0,
    );
    expect(screen.queryByRole("listbox")).toBeNull();
    await user.keyboard("{Enter}");
    expect(router.state.location.pathname).toBe("/");
  });

  it("rejects a response that fails the contract schema", async () => {
    const { user, input } = await setup([{ kind: "user", id: "", title: "<b>x</b>" }]);
    await user.type(input, "laptop");
    expect(await screen.findAllByText("Search is unavailable. Try again later.")).not.toHaveLength(
      0,
    );
    expect(screen.queryByText("<b>x</b>")).toBeNull();
  });

  it("renders result text as text, never as markup", async () => {
    const { user, input } = await setup([
      { kind: "ticket", id: "SEC-INC-1", title: '<img src=x onerror="alert(1)">' },
    ]);
    await user.type(input, "img");
    const option = within(await screen.findByRole("listbox")).getByRole("option");
    expect(option.querySelector("img")).toBeNull();
    expect(option.textContent).toContain('<img src=x onerror="alert(1)">');
  });

  it("shows the placeholder for a title its maskedFields names, a lookalike as text (AN-083)", async () => {
    const { user, input } = await setup([
      { kind: "ticket", id: "SEC-INC-48390", title: "[CID masked]", maskedFields: ["title"] },
      { kind: "ticket", id: "SEC-INC-48391", title: "[CID masked]", maskedFields: [] },
    ]);
    await user.type(input, "SEC-INC");
    await screen.findByRole("listbox", { name: "Search results" });
    const [masked, lookalike] = options();
    expect(masked?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked?.textContent).toContain("Client data masked");
    expect(masked?.textContent).not.toContain("[CID masked]");
    expect(lookalike?.querySelector("[data-cid-masked]")).toBeNull();
    expect(lookalike?.querySelector("span")?.textContent).toBe("[CID masked]");
  });

  it("announces the state in a live region", async () => {
    const { user, input } = await setup();
    await user.type(input, "laptop");
    await screen.findByRole("listbox");
    const live = within(screen.getByRole("search")).getByRole("status");
    expect(live.textContent).toBe("4 results");
  });
});

describe("search shortcuts", () => {
  it("focuses the search with / from the page", async () => {
    const { user, input } = await setup();
    screen.getByRole("main").focus();
    await user.keyboard("/");
    expect(document.activeElement).toBe(input);
    expect((input as HTMLInputElement).value).toBe("");
  });

  it("focuses the search with Ctrl+K", async () => {
    const { user, input } = await setup();
    screen.getByRole("main").focus();
    await user.keyboard("{Control>}k{/Control}");
    expect(document.activeElement).toBe(input);
  });

  it("does not steal / while typing in another field", async () => {
    const { user, input } = await setup();
    const other = document.createElement("textarea");
    other.setAttribute("aria-label", "Comment");
    screen.getByRole("main").append(other);
    other.focus();
    await user.keyboard("a/b");
    expect(document.activeElement).toBe(other);
    expect(other.value).toBe("a/b");
    expect(document.activeElement).not.toBe(input);
  });

  it("types / into the search itself", async () => {
    const { user, input } = await setup([]);
    await user.click(input);
    await user.keyboard("10/");
    expect((input as HTMLInputElement).value).toBe("10/");
  });
});

describe("entityKindLabel", () => {
  const t = createTranslator(appCatalogs(), "en", { strict: true });

  it("labels known kinds and falls back for unknown ones", () => {
    expect(entityKindLabel("firewall_rule:88", t)).toBe("Firewall rule");
    expect(entityKindLabel("spaceship:1", t)).toBe("Entity");
    expect(entityKindLabel("", t)).toBe("Entity");
  });
});

describe("the search debounce", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("keeps no timer while the field is idle, so none fires after a test's teardown, and drops the pending one on unmount", () => {
    vi.useFakeTimers();
    const hook = renderHook(({ value }) => useDebounced(value, SEARCH_DEBOUNCE_MS), {
      initialProps: { value: "" },
    });
    expect(vi.getTimerCount()).toBe(0);

    hook.rerender({ value: "lap" });
    expect(hook.result.current).toBe("");
    expect(vi.getTimerCount()).toBe(1);
    act(() => {
      vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS);
    });
    expect(hook.result.current).toBe("lap");
    expect(vi.getTimerCount()).toBe(0);

    hook.rerender({ value: "laptop" });
    expect(vi.getTimerCount()).toBe(1);
    hook.unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
