import { operations } from "@vibesoar/contracts-ts";
import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { buildMenu } from "../home/menu";
import { groupSidebar, sidebarPageIds, entryKey, groupEntries } from "../shell/groupSidebar";
import type { SearchHit } from "../shell/queries";
import { DEMO_PEOPLE, serverQueues, type DemoLogin } from "../shell/test/demoWorld";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { CommandPalette } from "./CommandPalette";
import { hitGroup, palettePages, parseQuery } from "./model";

/** Every request the app sends, with its method (the palette may only read). */
const sent: { method: string; url: string }[] = [];
server.events.on("request:start", ({ request }) => {
  sent.push({ method: request.method, url: request.url });
});

const session = operations.getMe?.response as {
  user: { id: string; displayName: string; roles: string[]; groupIds?: string[] };
};

/** Signs in as a person of backlog section 2, with the queues the API lists for them. */
function servePerson(login: DemoLogin) {
  const person = DEMO_PEOPLE[login];
  server.use(
    http.get(apiUrl("/me"), () =>
      HttpResponse.json({
        ...session,
        user: {
          ...session.user,
          id: person.id,
          displayName: person.displayName,
          roles: person.roles,
          groupIds: person.groupIds,
        },
      }),
    ),
    http.get(apiUrl("/queues"), () =>
      HttpResponse.json(serverQueues(person.roles, person.groupIds)),
    ),
  );
}

/** A masked work item as the API answers it without need-to-know (NFR-07, AN-083). */
const MASKED: SearchHit = {
  kind: "ticket",
  id: "SEC-INC-48390",
  title: "[CID masked]",
  maskedFields: ["title"],
};
/** A real title that reads like the marker: not named in maskedFields, so it is text. */
const LOOKALIKE: SearchHit = {
  kind: "ticket",
  id: "SEC-INC-48391",
  title: "[CID masked]",
  maskedFields: [],
};
const PLACEHOLDER =
  "Client data masked" +
  "This content holds client identifying data (CID). It is shown only to people with need-to-know.";

const HITS: SearchHit[] = [
  { kind: "ticket", id: "FW-REQ-31402", title: "Finance clients to Srv-Finance SMB" },
  MASKED,
  {
    kind: "entity",
    id: "firewall_rule:fg-zh-core-88",
    title: "Rule #88 Office-Clients to Srv-Finance, SMB",
    subtitle: "FortiGate FG-ZH-CORE",
  },
  { kind: "entity", id: "user:jmeier", title: "Jana Meier", subtitle: "Finance" },
  { kind: "entity", id: "zone:srv-finance", title: "Srv-Finance" },
];

function serveSearch(body: SearchHit[] = HITS) {
  const queries: string[] = [];
  server.use(
    http.get(apiUrl("/search"), ({ request }) => {
      queries.push(new URL(request.url).searchParams.get("q") ?? "");
      return HttpResponse.json(body);
    }),
  );
  return queries;
}

/**
 * Opens the command palette (RD-010) from the top bar. The tests prove that the pages are the
 * person's own sidebar, the items only what `GET /search` returned (masked stays masked),
 * keyboard only from open to Escape, and that it never sends anything but reads.
 */
async function openPalette(path = "/") {
  const rendered = await renderApp(path, { palette: CommandPalette });
  const button = within(screen.getByRole("banner")).getByRole("button", {
    name: "Search or jump to",
  });
  await rendered.user.click(button);
  const dialog = screen.getByRole("dialog", { name: "Search or jump to" });
  const input = within(dialog).getByRole("combobox", {
    name: "Search work items, devices, users and more",
  });
  return { ...rendered, button, dialog, input };
}

/** The menu waits for GET /me and GET /queues; the palette shares the same cache. */
async function waitForTheMenu(nav: HTMLElement): Promise<void> {
  await waitFor(() => {
    expect(within(nav).getAllByRole("link").length).toBeGreaterThan(0);
  });
}

async function unfoldEveryGroup(
  nav: HTMLElement,
  user: Awaited<ReturnType<typeof openPalette>>["user"],
): Promise<void> {
  for (const heading of within(nav).getAllByRole("heading", { level: 2 })) {
    const toggle = within(heading).getByRole("button");
    if (toggle.getAttribute("aria-expanded") === "false") await user.click(toggle);
  }
}

const options = (dialog: HTMLElement) =>
  within(within(dialog).getByRole("listbox", { name: "Search results" })).getAllByRole("option");

/** An option's title: the first line, exactly as rendered. */
const titleOf = (option: HTMLElement) =>
  option.querySelector(":scope > span > span:first-child")?.textContent ?? "";

/** An option's second line: the kind, id and subtitle, or the page's group. */
const metaOf = (option: HTMLElement) =>
  option.querySelector(":scope > span > span:nth-child(2)")?.textContent ?? "";

function groupNames(dialog: HTMLElement): string[] {
  return within(within(dialog).getByRole("listbox"))
    .getAllByRole("group")
    .map(
      (group) =>
        document.getElementById(group.getAttribute("aria-labelledby") ?? "")?.textContent ?? "",
    );
}

describe("parseQuery", () => {
  it("reads the scope prefixes", () => {
    expect(parseQuery("#88")).toEqual({ scope: "rules", text: "88" });
    expect(parseQuery(" @ meier ")).toEqual({ scope: "people", text: "meier" });
    expect(parseQuery(">appr")).toEqual({ scope: "pages", text: "appr" });
    expect(parseQuery("FW-REQ")).toEqual({ scope: "all", text: "FW-REQ" });
    expect(parseQuery("")).toEqual({ scope: "all", text: "" });
  });

  it("files a hit by the id the API returned", () => {
    expect(HITS.map(hitGroup)).toEqual(["workItems", "workItems", "rules", "people", "entities"]);
  });
});

/**
 * Entries per person, from backlog section 2 (folded groups count). NB-070: Sources,
 * Connectors and Flows merged into Platform › Capabilities (pfrei, auditor1, admin1).
 * FT-092: Signals and Suppressions in My work for the roles that read them (Signals only
 * for the approver msteiner). AN-041: pfrei gains the insider cases and the CTI sources,
 * auditor1 the breach register, the legal holds and the CTI sources, admin1 the CTI sources.
 */
const SECTION_2: Record<DemoLogin, number> = {
  avogel: 10,
  rkeller: 17,
  pfrei: 21,
  msteiner: 10,
  auditor1: 25,
  admin1: 6,
  jmeier: 9,
};

describe.each(Object.keys(DEMO_PEOPLE) as DemoLogin[])("the pages of %s", (login) => {
  it("are exactly the sidebar's, built from the same model", () => {
    const person = DEMO_PEOPLE[login];
    const model = groupSidebar(
      buildMenu({
        roles: person.roles,
        groupIds: person.groupIds,
        queues: serverQueues(person.roles, person.groupIds),
      }),
      { roles: person.roles, groupIds: person.groupIds },
    );
    const keys = palettePages(model).map((page) => page.key);
    const sidebar = [
      ...model.groups.flatMap(groupEntries).map(entryKey),
      ...model.newMenu.map(entryKey),
    ];
    expect(new Set(keys)).toEqual(new Set(sidebar));
    expect(keys).toHaveLength(new Set(keys).size);
    const keysBesideThePersonsQueues = keys.filter((key) => !key.startsWith("queue:"));
    expect(new Set(keysBesideThePersonsQueues)).toEqual(new Set(sidebarPageIds(model)));
  });

  it("list in the palette what the sidebar and New ▾ show, nothing more", async () => {
    servePerson(login);
    const { user, dialog, input } = await openPalette();
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    await waitForTheMenu(nav);
    await user.type(input, ">");
    const fromSidebar = () => options(dialog).filter((option) => metaOf(option) !== "New");
    await waitFor(() => expect(fromSidebar()).toHaveLength(SECTION_2[login]));

    await user.keyboard("{Escape}");
    await unfoldEveryGroup(nav, user);
    const sidebarTitles = within(nav)
      .getAllByRole("link")
      .map((link) => link.querySelector("span")?.textContent ?? "");
    const newButton = within(screen.getByRole("banner")).queryByRole("button", { name: /^New/ });
    let newTitles: string[] = [];
    if (newButton !== null) {
      await user.click(newButton);
      const panel = document.getElementById(newButton.getAttribute("aria-controls") ?? "");
      newTitles = within(panel as HTMLElement)
        .getAllByRole("link")
        .map((link) => link.textContent ?? "");
      await user.keyboard("{Escape}");
    }

    await user.keyboard("{Control>}k{/Control}");
    const again = screen.getByRole("dialog", { name: "Search or jump to" });
    await user.type(within(again).getByRole("combobox"), ">");
    const titles = options(again).map(titleOf);
    expect(titles.sort()).toEqual([...sidebarTitles, ...newTitles].sort());
    expect(titles).toHaveLength(SECTION_2[login] + newTitles.length);
  });
});

describe("items", () => {
  it("shows only what GET /search returned, masked titles masked, without other calls", async () => {
    const queries = serveSearch();
    const { user, dialog, input } = await openPalette();
    const from = sent.length;
    await user.type(input, "Finance");
    await waitFor(() => expect(groupNames(dialog)).toContain("Work items"));
    expect(queries).toEqual(["Finance"]);
    expect(groupNames(dialog).slice(0, 4)).toEqual([
      "Firewall rules",
      "Work items",
      "People",
      "Entities",
    ]);

    const hits = options(dialog).slice(0, HITS.length);
    const shown = [HITS[2], HITS[0], HITS[1], HITS[3], HITS[4]] as SearchHit[];
    hits.forEach((option, i) => {
      const hit = shown[i] as SearchHit;
      expect(titleOf(option)).toBe(hit === MASKED ? PLACEHOLDER : hit.title);
      expect(option.textContent).toContain(hit.id);
      const metaBesideIdAndSubtitle = metaOf(option)
        .replace(hit.id, "")
        .replace(hit.subtitle ?? "", "");
      expect(metaBesideIdAndSubtitle).toMatch(/^(Work item|Firewall rule|User|Zone)$/);
    });
    const masked = hits.find((option) => option.textContent?.includes(MASKED.id));
    expect(masked && titleOf(masked)).toBe(PLACEHOLDER);
    expect(masked?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked?.textContent).not.toContain(MASKED.title);

    const requestsSinceOpening = sent.slice(from);
    expect(requestsSinceOpening.every((request) => request.method === "GET")).toBe(true);
    expect(requestsSinceOpening.map((request) => new URL(request.url).pathname)).toEqual([
      "/api/v1/search",
    ]);
  });

  it("shows a real title that reads like the marker as text (AN-083)", async () => {
    serveSearch([LOOKALIKE]);
    const { user, dialog, input } = await openPalette();
    await user.type(input, "48391");
    await waitFor(() => expect(groupNames(dialog)).toContain("Work items"));
    const [option] = options(dialog);
    expect(option && titleOf(option)).toBe(LOOKALIKE.title);
    expect(option?.querySelector("[data-cid-masked]")).toBeNull();
  });

  it("scopes # to rules, @ to people and > to pages (no search)", async () => {
    servePerson("rkeller");
    const queries = serveSearch();
    const { user, dialog, input } = await openPalette();
    await user.type(input, "#88");
    await waitFor(() => expect(groupNames(dialog)).toEqual(["Firewall rules"]));
    expect(within(dialog).getByText("Scope: firewall rules")).toBeTruthy();
    expect(queries).toEqual(["88"]);

    await user.clear(input);
    await user.type(input, "@meier");
    await waitFor(() => expect(groupNames(dialog)).toEqual(["People"]));
    expect(options(dialog).map(titleOf)).toEqual(["Jana Meier"]);

    await user.clear(input);
    await user.type(input, ">assigned");
    await waitFor(() => expect(groupNames(dialog)).toEqual(["Pages and forms in your sidebar"]));
    expect(options(dialog).map(titleOf)).toEqual(["Assigned to me"]);
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(queries).toEqual(["88", "meier"]);
  });

  it("lists the recently opened ids before anything is typed", async () => {
    serveSearch();
    const { dialog } = await openPalette("/tickets/SEC-INC-48213");
    expect(groupNames(dialog)[0]).toBe("Recently opened");
    expect(titleOf(options(dialog)[0] as HTMLElement)).toBe("SEC-INC-48213");
  });

  it("says when the search failed, and still lists pages", async () => {
    servePerson("rkeller");
    server.use(http.get(apiUrl("/search"), () => HttpResponse.json({}, { status: 503 })));
    const { user, dialog, input } = await openPalette();
    await user.type(input, "assigned");
    await waitFor(() =>
      expect(within(dialog).getByRole("status").textContent).toBe(
        "Search is unavailable. Pages still work.",
      ),
    );
    expect(options(dialog).map(titleOf)).toContain("Assigned to me");
  });
});

describe("keyboard only", () => {
  it("opens, types, moves, opens a work item and returns focus", async () => {
    serveSearch();
    const { user, router } = await renderApp("/", { palette: CommandPalette });
    screen.getByRole("main").focus();
    await user.keyboard("{Control>}k{/Control}");
    const dialog = screen.getByRole("dialog", { name: "Search or jump to" });
    const input = within(dialog).getByRole("combobox");
    expect(document.activeElement).toBe(input);
    await user.keyboard("FW-REQ");
    await waitFor(() => expect(groupNames(dialog)).toContain("Work items"));
    const first = options(dialog)[0] as HTMLElement;
    expect(input.getAttribute("aria-activedescendant")).toBe(first.id);
    expect(first.getAttribute("aria-selected")).toBe("true");
    await user.keyboard("{ArrowDown}");
    const second = options(dialog)[1] as HTMLElement;
    expect(input.getAttribute("aria-activedescendant")).toBe(second.id);
    expect(second.textContent).toContain("FW-REQ-31402");
    await user.keyboard("{ArrowUp}{ArrowUp}{ArrowDown}{ArrowDown}");
    expect(input.getAttribute("aria-activedescendant")).toBe(second.id);
    await user.keyboard("{Enter}");
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/FW-REQ-31402"));
    expect(document.activeElement).toBe(screen.getByRole("main"));
  });

  it("opens a work item in the side peek with Shift+Enter", async () => {
    serveSearch();
    const { user, router, input } = await openPalette();
    await user.type(input, "FW-REQ");
    await waitFor(() => expect(screen.getAllByRole("option").length).toBeGreaterThan(1));
    await user.keyboard("{ArrowDown}{Shift>}{Enter}{/Shift}");
    expect(screen.queryByRole("dialog", { name: "Search or jump to" })).toBeNull();
    await waitFor(() =>
      expect((router.state.location.search as { peek?: string }).peek).toBe("FW-REQ-31402"),
    );
    expect(router.state.location.pathname).toBe("/");
  });

  it("opens a page with Enter", async () => {
    servePerson("rkeller");
    const { user, router, input } = await openPalette();
    await user.type(input, ">assigned");
    await waitFor(() =>
      expect(screen.getAllByRole("option").map(titleOf)).toEqual(["Assigned to me"]),
    );
    await user.keyboard("{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/queues/mine"));
  });

  it("closes with Escape and returns focus to the button", async () => {
    const { user, button } = await openPalette();
    await user.keyboard("abc{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(button);
  });

  it("keeps Tab inside the dialog", async () => {
    const { user, dialog, input } = await openPalette();
    const close = within(dialog).getByRole("button", { name: "Close (Esc)" });
    await user.tab();
    expect(document.activeElement).toBe(close);
    await user.tab();
    expect(document.activeElement).toBe(input);
    await user.tab({ shift: true });
    expect(document.activeElement).toBe(close);
    await user.click(close);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("accessibility", () => {
  it("is a named modal dialog with a clean combobox pattern", async () => {
    serveSearch();
    const { user, dialog, input } = await openPalette();
    await user.type(input, "Finance");
    await waitFor(() => expect(groupNames(dialog)).toContain("Work items"));

    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(within(dialog).getAllByRole("search")).toHaveLength(1);
    const listbox = within(dialog).getByRole("listbox", { name: "Search results" });
    expect(input.getAttribute("aria-expanded")).toBe("true");
    expect(input.getAttribute("aria-controls")).toBe(listbox.id);
    expect(input.getAttribute("aria-autocomplete")).toBe("list");
    const selected = within(listbox).getAllByRole("option", { selected: true });
    expect(selected).toHaveLength(1);
    expect(input.getAttribute("aria-activedescendant")).toBe(selected[0]?.id);

    for (const role of ["button", "combobox", "listbox", "option", "group", "search", "region"]) {
      const all = within(dialog).queryAllByRole(role);
      expect(within(dialog).queryAllByRole(role, { name: /\S/ }), role).toHaveLength(all.length);
    }
    for (const option of within(listbox).getAllByRole("option")) {
      expect(option.closest('[role="group"]')).not.toBeNull();
    }
    const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const attr of [
      "aria-labelledby",
      "aria-describedby",
      "aria-controls",
      "aria-activedescendant",
    ]) {
      for (const el of dialog.querySelectorAll(`[${attr}]`)) {
        for (const ref of (el.getAttribute(attr) ?? "").split(/\s+/)) {
          expect(document.getElementById(ref), `${attr}=${ref}`).not.toBeNull();
        }
      }
    }
    for (const el of dialog.querySelectorAll("[tabindex]")) {
      expect(Number(el.getAttribute("tabindex"))).toBeLessThanOrEqual(0);
    }
    for (const svg of dialog.querySelectorAll("svg")) {
      expect(svg.getAttribute("aria-hidden")).toBe("true");
    }
    const liveRegionWithTheCount = within(dialog).getByRole("status");
    expect(liveRegionWithTheCount.textContent).toMatch(/\d+ results?/);
    expect(
      within(dialog).getByText("Nothing here approves, runs or changes a state."),
    ).toBeTruthy();
  });
});
