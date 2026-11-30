import { screen } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { isCanaryItem, mayComment } from "./ticketSlots";

function serveMe(roles: string[]) {
  const me = operations["getMe"]?.response as { user: Record<string, unknown> };
  server.use(
    http.get(apiUrl("/me"), () => HttpResponse.json({ ...me, user: { ...me.user, roles } })),
  );
}

describe("activity feed on the ticket page, mounted through the main.afterContext slot", () => {
  it("shows the feed with the composer for an analyst", async () => {
    serveMe(["analyst_l2"]);
    await renderApp("/tickets/SEC-INC-48213");
    expect(await screen.findByRole("heading", { level: 2, name: "Activity" })).toBeDefined();
    expect(await screen.findByRole("textbox", { name: "Add a comment" })).toBeDefined();
  });

  it("is read only for an auditor", async () => {
    serveMe(["auditor"]);
    await renderApp("/tickets/SEC-INC-48213");
    expect(await screen.findByRole("heading", { level: 2, name: "Activity" })).toBeDefined();
    expect(screen.queryByRole("textbox", { name: "Add a comment" })).toBeNull();
  });

  it("offers the composer only to roles that may comment", () => {
    expect(mayComment(undefined)).toBe(false);
    expect(mayComment(["auditor"])).toBe(false);
    expect(mayComment(["platform_admin"])).toBe(false);
    expect(mayComment(["auditor", "approver"])).toBe(true);
    expect(mayComment(["analyst_l1"])).toBe(true);
  });

  it("offers no composer on a canary's item, but on a rehearsal in a real team", () => {
    expect(isCanaryItem({ tags: ["testing"], assignmentGroupId: "knots-canary" })).toBe(true);
    expect(isCanaryItem({ tags: ["testing"], assignmentGroupId: "soc-l2" })).toBe(false);
    expect(isCanaryItem({ tags: [], assignmentGroupId: "knots-canary" })).toBe(false);
    expect(isCanaryItem({ tags: ["testing"] })).toBe(false);
    expect(isCanaryItem({ assignmentGroupId: "soc-l2" })).toBe(false);
  });
});
