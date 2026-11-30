import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { serveFlows } from "../flows/test/fixtures";
import { renderApp } from "../shell/test/render";
import { requestedUrls, server, TEST_ORIGIN } from "../shell/test/server";
import { DEMO_USERS, PERSONAS, worldHandlers, type DemoUser } from "./test/world";

const REALM = resolve(import.meta.dirname, "../../../../infra/keycloak/import/vibesoar-realm.json");

interface Expected {
  /** The Home windows, in page order. */
  windows: string[];
  /** The tiles of "Needs you now" (their labels). */
  tiles?: string[];
  /** API paths Home must never ask for this person (the policy gives them no such data). */
  never: RegExp[];
}

const SIDE = ["home.reporting-clocks", "home.latest-handover", "home.recently-opened"];
const BUSINESS_DATA = /^\/api\/v1\/(queues|approvals|shift-handovers|reporting|tickets)/;

/**
 * RD-012 acceptance: each demo user's Home shows the windows of the mockup for their role,
 * and asks for no data they could not see before (U5: access does not widen). The world of
 * each person (./test/world.ts) answers as the APIs do for them.
 */
const EXPECTED: Readonly<Record<DemoUser, Expected>> = {
  avogel: {
    windows: ["home.needs-you-now", "home.my-queue", ...SIDE],
    tiles: ["SLA breached · SOC L1", "SLA at risk · SOC L1", "Handover from A. Vogel"],
    never: [/^\/api\/v1\/approvals\/inbox/, /^\/api\/v1\/sources/, /^\/api\/v1\/canar/],
  },
  rkeller: {
    windows: ["home.needs-you-now", "home.my-queue", ...SIDE],
    tiles: [
      "Your decision",
      "SLA breached · 2 teams",
      "SLA at risk · 2 teams",
      "Handover from A. Vogel",
    ],
    never: [/^\/api\/v1\/sources/, /^\/api\/v1\/portal\/requests/],
  },
  pfrei: {
    windows: ["home.needs-you-now", "home.my-queue", "home.canaries", "home.sources", ...SIDE],
    tiles: [
      "Your decision",
      "SLA breached · 3 teams",
      "SLA at risk · 3 teams",
      "Handover from A. Vogel",
    ],
    never: [/^\/api\/v1\/portal\//],
  },
  msteiner: {
    windows: [
      "home.needs-you-now",
      "home.my-queue",
      "home.reporting-clocks",
      "home.recently-opened",
    ],
    tiles: ["Your decision"],
    never: [
      /^\/api\/v1\/shift-handovers/,
      /^\/api\/v1\/sources/,
      /^\/api\/v1\/queues\/network-security\/tickets/,
    ],
  },
  auditor1: {
    windows: ["home.my-queue", "home.reporting-clocks", "home.recently-opened"],
    never: [
      /^\/api\/v1\/shift-handovers/,
      /^\/api\/v1\/approvals\/inbox/,
      /^\/api\/v1\/sources/,
      /^\/api\/v1\/queues\/(?!mine\/)[^/]+\/tickets/,
    ],
  },
  admin1: {
    windows: ["home.canaries", "home.sources"],
    never: [BUSINESS_DATA, /^\/api\/v1\/portal\//],
  },
  jmeier: {
    windows: ["home.portal-start", "home.my-requests"],
    never: [
      /^\/api\/v1\/queues\/[^/]+\/tickets/,
      /^\/api\/v1\/reporting/,
      /^\/api\/v1\/shift-handovers/,
      /^\/api\/v1\/sources/,
    ],
  },
};

function windowIds(): string[] {
  return [...document.querySelectorAll("main section[data-window-id]")].map(
    (section) => section.getAttribute("data-window-id") ?? "",
  );
}

describe("Home per demo user", () => {
  it("uses the realm's people, teams and roles", () => {
    const realm = JSON.parse(readFileSync(REALM, "utf8")) as {
      users: { username: string; realmRoles?: string[]; groups?: string[] }[];
    };
    for (const id of DEMO_USERS) {
      const user = realm.users.find((entry) => entry.username === id);
      expect(user, id).toBeDefined();
      const persona = PERSONAS[id];
      for (const role of persona.roles) expect(user?.realmRoles ?? [], id).toContain(role);
      expect(persona.groupIds, id).toEqual((user?.groups ?? []).map((g) => g.replace(/^\//, "")));
    }
  });

  for (const id of DEMO_USERS) {
    it(`shows ${id} the windows of their role and nothing new`, async () => {
      const expected = EXPECTED[id];
      server.use(...worldHandlers(PERSONAS[id], Date.now(), TEST_ORIGIN));
      /** In the demo, admin1 wrote and deployed the TEST version: nothing waits for them. */
      const wroteAndDeployedTheTestVersion = id === "admin1";
      if (wroteAndDeployedTheTestVersion) serveFlows();
      const before = requestedUrls.length;
      await renderApp("/");
      const last = expected.windows.at(-1) ?? "";
      await waitFor(() => expect(windowIds()).toContain(last));
      const everyWindowsDataArrived = () => expect(screen.queryByText("Loading…")).toBeNull();
      await waitFor(everyWindowsDataArrived);
      expect(windowIds()).toEqual(expected.windows);
      for (const prefixedStateKeyNeverARecordValue of windowIds()) {
        expect(prefixedStateKeyNeverARecordValue).toMatch(/^home\.[a-z-]+$/);
      }

      const needs = screen.queryByRole("region", { name: "Needs you now" });
      if (expected.tiles === undefined) {
        expect(needs).toBeNull();
      } else {
        if (needs === null) throw new Error(`${id}: no "Needs you now"`);
        const labels = () =>
          within(needs)
            .getAllByRole("listitem")
            .map((tile) => tile.firstElementChild?.textContent);
        await waitFor(() => expect(labels()).toEqual(expected.tiles));
      }

      const paths = requestedUrls
        .slice(before)
        .map((url) => new URL(url).pathname)
        .filter((path) => path.startsWith("/api/"));
      for (const pattern of expected.never) {
        expect(
          paths.filter((path) => pattern.test(path)),
          `${id} asked for ${String(pattern)}`,
        ).toEqual([]);
      }
    });
  }

  it("lists in My queue only the work items assigned to the person", async () => {
    server.use(...worldHandlers(PERSONAS.avogel, Date.now(), TEST_ORIGIN));
    await renderApp("/");
    const queue = await screen.findByRole("region", { name: "My queue" });
    const table = await within(queue).findByRole("table", { name: "Next by SLA deadline" });
    expect(
      within(table)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ).toEqual(["SEC-INC-48244"]);
    const quickViewsOfAnL1WithOneTeam = within(
      within(queue).getByRole("group", { name: "Quick views" }),
    )
      .getAllByRole("button")
      .map((button) => button.textContent);
    expect(quickViewsOfAnL1WithOneTeam).toEqual(["Assigned to me 1", "SOC L1 2"]);
  });
});
