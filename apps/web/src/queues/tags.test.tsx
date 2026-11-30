import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { serveCatalog } from "../tags/test/fixtures";
import {
  INCIDENT,
  UNASSIGNED_INCIDENT,
  serveQueue,
  stopRecording,
  ticket,
  type QueueServer,
} from "./test/fixtures";

afterEach(() => stopRecording());

/**
 * Tags in the work item list (LIVE L12): the tag column, the filters "any of" and "none of",
 * and "Show test items" (off by default, in the URL). Test items stay hidden until the switch
 * is on, and then show with their striped `testing` chip.
 */
const main = () => screen.getByRole("main");

const CANARY = ticket({
  id: "SEC-INC-48301",
  type: "incident",
  title: "KNOTS canary: Defender XDR alert on canary-ws-01",
  state: "in_progress",
  tags: ["testing"],
});
const TAGGED = { ...INCIDENT, tags: ["phishing-campaign-2026-10", "third-party"] };
const LIST = { "soc-l2": [TAGGED, UNASSIGNED_INCIDENT, CANARY] };

async function open(path = "/queues/soc-l2") {
  const app = await renderApp(path, { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1 });
  await within(main()).findByRole("table");
  return app;
}

function lastQuery(api: QueueServer): URLSearchParams {
  const calls = api.requests.filter((r) => r.path.endsWith("/tickets"));
  return new URLSearchParams(calls.at(-1)?.search ?? "");
}

async function rowIds() {
  const table = await within(main()).findByRole("table");
  return within(table)
    .getAllByRole("row")
    .slice(1)
    .map((row) => row.querySelector("a")?.textContent);
}

describe("tags in the work item list", { timeout: 20_000 }, () => {
  it("shows a tag column with the catalog labels", async () => {
    serveCatalog();
    serveQueue({ tickets: LIST });
    await open();
    const row = (await within(main()).findByRole("link", { name: TAGGED.id })).closest(
      "tr",
    ) as HTMLElement;
    const tags = await within(row).findByRole("list", { name: `Tags of ${TAGGED.id}` });
    await within(tags).findByText("Third party");
    expect(within(tags).getByText("Phishing campaign 2026-10")).toBeTruthy();
    expect(within(main()).getByRole("columnheader", { name: "Tags" })).toBeTruthy();
  });

  it("hides test items by default and never sends includeTesting", async () => {
    serveCatalog();
    const api = serveQueue({ tickets: LIST });
    const { router } = await open();
    await waitFor(async () => expect(await rowIds()).toEqual([TAGGED.id, UNASSIGNED_INCIDENT.id]));
    expect(lastQuery(api).has("includeTesting")).toBe(false);
    const toggle = within(main()).getByRole("switch", { name: "Show test items" });
    expect((toggle as HTMLInputElement).checked).toBe(false);
    expect(router.state.location.search).not.toHaveProperty("testing");
  });

  it("“Show test items” puts the view in the URL and shows them with the testing chip", async () => {
    serveCatalog();
    const api = serveQueue({ tickets: LIST });
    const { user, router } = await open();
    await user.click(within(main()).getByRole("switch", { name: "Show test items" }));
    await waitFor(() => expect(lastQuery(api).get("includeTesting")).toBe("true"));
    expect(router.state.location.search).toMatchObject({ testing: "show" });
    await waitFor(async () => expect(await rowIds()).toContain(CANARY.id));
    const row = within(main()).getByRole("link", { name: CANARY.id }).closest("tr") as HTMLElement;
    expect(row.dataset.testItem).toBe("true");
    expect(within(row).getByText("Test item")).toBeTruthy();
    const headingCountWithTestItems = "3 work items";
    expect(within(main()).getByText(headingCountWithTestItems)).toBeTruthy();
  });

  it("a shared link with testing=show opens with test items", async () => {
    serveCatalog();
    const api = serveQueue({ tickets: LIST });
    await open("/queues/soc-l2?testing=show");
    await waitFor(async () => expect(await rowIds()).toContain(CANARY.id));
    expect(lastQuery(api).get("includeTesting")).toBe("true");
    expect(
      (within(main()).getByRole("switch", { name: "Show test items" }) as HTMLInputElement).checked,
    ).toBe(true);
  });

  it("filters by tag: any of and none of, never one tag in both", async () => {
    serveCatalog();
    const api = serveQueue({ tickets: LIST });
    const { user, router } = await open();
    await user.click(within(main()).getByRole("button", { name: "Tags: any of" }));
    const any = within(main()).getByRole("group", { name: "Tags: any of" });
    const testTagWhileTestItemsAreHidden = within(any).queryByLabelText("Test item");
    expect(testTagWhileTestItemsAreHidden).toBeNull();
    await user.click(await within(any).findByLabelText("Third party"));
    await waitFor(() => expect(lastQuery(api).get("tag")).toBe("third-party"));
    await waitFor(async () => expect(await rowIds()).toEqual([TAGGED.id]));
    expect(router.state.location.search).toMatchObject({ tag: "third-party" });

    await user.click(within(main()).getByRole("button", { name: /Tags: none of/ }));
    const none = within(main()).getByRole("group", { name: "Tags: none of" });
    await user.click(within(none).getByLabelText("Third party"));
    await waitFor(() => expect(lastQuery(api).get("excludeTag")).toBe("third-party"));
    expect(lastQuery(api).has("tag")).toBe(false);
    await waitFor(async () => expect(await rowIds()).toEqual([UNASSIGNED_INCIDENT.id]));
  });

  it("without a tag catalog (employees) the list still works and shows no tag filters", async () => {
    const catalog = serveCatalog();
    serveQueue({
      tickets: LIST,
      me: {
        user: { id: "jmeier", displayName: "Jana Meier", roles: ["employee"], groupIds: [] },
        expiresAt: "2026-10-27T09:30:00Z",
        idleExpiresAt: "2026-10-27T08:05:00Z",
        stepUpAt: null,
      },
    });
    await open();
    expect(within(main()).queryByRole("button", { name: "Tags: any of" })).toBeNull();
    expect(catalog.count()).toBe(0);
  });
});
