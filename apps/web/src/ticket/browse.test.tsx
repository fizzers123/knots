import { screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { browsePosition, forgetList, rememberList, sameOriginPath } from "../shell/browse";
import { renderApp } from "../shell/test/render";

afterEach(() => forgetList());

describe("browsePosition", () => {
  it("finds the work item in the remembered list", () => {
    rememberList({ caption: "SOC L2", href: "/queues/soc-l2?sort=sla", ids: ["A", "B", "C"] });
    expect(browsePosition("B")).toEqual({
      caption: "SOC L2",
      href: "/queues/soc-l2?sort=sla",
      position: 2,
      total: 3,
      previous: "A",
      next: "C",
    });
    expect(browsePosition("A")?.previous).toBeUndefined();
    expect(browsePosition("C")?.next).toBeUndefined();
  });

  it("knows nothing of a work item outside the list", () => {
    rememberList({ caption: "SOC L2", href: "/queues/soc-l2", ids: ["A"] });
    expect(browsePosition("Z")).toBeUndefined();
  });

  it("ignores a stored list that points outside the app", () => {
    window.sessionStorage.setItem(
      "knots.browse",
      JSON.stringify({ caption: "x", href: "//evil.example/", ids: ["A"] }),
    );
    expect(browsePosition("A")).toBeUndefined();
  });

  it.each([
    "/\\evil.example",
    "/\\evil.example/queues",
    "//evil.example",
    "javascript:alert(1)",
    "/%5Cevil.example",
    "/%5cevil.example",
    "/%2F%2Fevil.example",
    "/\t/evil.example",
    "https://evil.example/",
    "queues/soc-l2",
  ])(
    "refuses the stored href %s, which leaves the origin (LR-14: the browser resolves `/\\host` like `//host`)",
    (href) => {
      window.sessionStorage.setItem(
        "knots.browse",
        JSON.stringify({ caption: "x", href, ids: ["A"] }),
      );
      expect(browsePosition("A")).toBeUndefined();
      expect(sameOriginPath(href)).toBeUndefined();
      forgetList();
      rememberList({ caption: "x", href, ids: ["A"] });
      expect(browsePosition("A")).toBeUndefined();
    },
  );

  it("keeps an in-app path with its query and fragment", () => {
    expect(sameOriginPath("/queues/soc-l2?sort=sla&tag=a#top")).toBe(
      "/queues/soc-l2?sort=sla&tag=a#top",
    );
    expect(sameOriginPath("/search?q=%2F%2Fx")).toBe("/search?q=%2F%2Fx");
  });
});

describe("work item page", () => {
  it("offers Previous and Next within the list it was opened from", async () => {
    rememberList({
      caption: "SOC L2",
      href: "/queues/soc-l2",
      ids: ["SEC-INC-48212", "SEC-INC-48213", "SEC-INC-48214"],
    });
    await renderApp("/tickets/SEC-INC-48213");
    const nav = await screen.findByRole("navigation", { name: "Browse the list" });
    expect(within(nav).getByText("2 of 3")).toBeTruthy();
    expect(within(nav).getByRole("link", { name: "Previous" }).getAttribute("href")).toBe(
      "/tickets/SEC-INC-48212",
    );
    expect(within(nav).getByRole("link", { name: "Next" }).getAttribute("href")).toBe(
      "/tickets/SEC-INC-48214",
    );
    expect(within(nav).getByRole("link", { name: "← SOC L2" }).getAttribute("href")).toBe(
      "/queues/soc-l2",
    );
  });

  it("shows no navigation when opened from elsewhere", async () => {
    await renderApp("/tickets/SEC-INC-48213");
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByRole("navigation", { name: "Browse the list" })).toBeNull();
  });
});
