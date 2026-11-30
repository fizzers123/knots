import { screen, within } from "@testing-library/react";
import { createRoute } from "@tanstack/react-router";
import { describe, expect, it } from "vitest";

import type { RouteFactory } from "../shell/registry";
import { renderApp } from "../shell/test/render";
import { EntityPanel } from "./EntityPanel";
import { LAPTOP, serveGraph } from "./test/graph";
import {
  collectEntityViews,
  entityViewModules,
  EntityViewsProvider,
  type EntityViewProps,
  type EntityViews,
} from "./views";

function Probe(props: EntityViewProps) {
  return (
    <section aria-label="probe">
      <output data-testid="probe">
        {JSON.stringify({
          entityId: props.entityId,
          kind: props.kind,
          level: props.headingLevel,
          os: props.attributes["os"],
        })}
      </output>
    </section>
  );
}

function Broken(): never {
  throw new Error("broken view");
}

function hostRoutes(views: EntityViews): RouteFactory {
  function Host() {
    return (
      <EntityViewsProvider views={views}>
        <EntityPanel entityId={LAPTOP} mode="page" trail={[]} headingLevel={1} />
      </EntityViewsProvider>
    );
  }
  return (parent) => [
    createRoute({ getParentRoute: () => parent, path: "/views", component: Host }),
  ];
}

async function renderWith(views: EntityViews) {
  serveGraph();
  await renderApp("/views", {
    featureModules: { "../viewhost/routes.tsx": { routes: hostRoutes(views) } },
  });
  return within(screen.getByRole("main"));
}

describe("entity views per kind", () => {
  it("renders a matching view between Sources and Fields with its props", async () => {
    const main = await renderWith(
      collectEntityViews({
        "../a/entityViews.tsx": { entityViews: [{ kinds: ["device"], id: "a", component: Probe }] },
      }),
    );
    const probe = await main.findByTestId("probe");
    expect(JSON.parse(probe.textContent ?? "")).toEqual({
      entityId: LAPTOP,
      kind: "device",
      level: 2,
      os: "Windows 11",
    });
    const order = [
      ...document.querySelectorAll("main section[aria-labelledby], main section[aria-label]"),
    ]
      .map(
        (section) =>
          section.getAttribute("aria-label") ??
          document.getElementById(section.getAttribute("aria-labelledby") ?? "")?.textContent,
      )
      .filter((name) => name === "Sources" || name === "probe" || name === "Fields");
    expect(order).toEqual(["Sources", "probe", "Fields"]);
  });

  it("skips views for other kinds", async () => {
    const main = await renderWith(
      collectEntityViews({
        "../a/entityViews.tsx": {
          entityViews: [{ kinds: ["service"], id: "a", component: Probe }],
        },
      }),
    );
    await main.findByRole("region", { name: "Fields" });
    expect(main.queryByTestId("probe")).toBeNull();
  });

  it("contains a broken view, the rest of the drawer stays", async () => {
    const original = console.error;
    const silenceTheCaughtErrorReactReports = () => undefined;
    console.error = silenceTheCaughtErrorReactReports;
    try {
      await expectContained();
    } finally {
      console.error = original;
    }
  });

  async function expectContained() {
    const main = await renderWith(
      collectEntityViews({
        "../a/entityViews.tsx": {
          entityViews: [
            { kinds: ["device"], id: "broken", component: Broken },
            { kinds: ["device"], id: "probe", component: Probe },
          ],
        },
      }),
    );
    expect(await main.findByText("This part could not be displayed.")).toBeTruthy();
    expect(main.getByTestId("probe")).toBeTruthy();
    expect(main.getByRole("region", { name: "Fields" })).toBeTruthy();
  }

  it("orders views and keeps the folder order for ties", () => {
    const { views } = collectEntityViews({
      "../b/entityViews.tsx": { entityViews: [{ kinds: ["user"], id: "b", component: Probe }] },
      "../a/entityViews.tsx": {
        entityViews: [
          { kinds: ["user"], id: "a.late", component: Probe, order: 5 },
          { kinds: ["user"], id: "a", component: Probe },
        ],
      },
    });
    expect(views.map((view) => view.id)).toEqual(["a", "b", "a.late"]);
  });

  it.each([
    [{}, /must export `entityViews`/],
    [{ entityViews: "x" }, /must be an array/],
    [{ entityViews: [3] }, /must be an object/],
    [{ entityViews: [{ kinds: ["device"], id: "", component: Probe }] }, /needs an id/],
    [{ entityViews: [{ kinds: [], id: "x", component: Probe }] }, /non-empty kinds/],
    [{ entityViews: [{ kinds: ["planet"], id: "x", component: Probe }] }, /unknown kind/],
    [{ entityViews: [{ kinds: ["device"], id: "x", component: 3 }] }, /needs a component/],
    [{ entityViews: [{ kinds: ["device"], id: "x", component: Probe, order: "1" }] }, /order/],
  ])("rejects a malformed module %#", (module, message) => {
    expect(() => collectEntityViews({ "../x/entityViews.tsx": module })).toThrow(message);
  });

  it("rejects duplicate ids across features", () => {
    const view = { kinds: ["device"], id: "same", component: Probe };
    expect(() =>
      collectEntityViews({
        "../a/entityViews.tsx": { entityViews: [view] },
        "../b/entityViews.tsx": { entityViews: [view] },
      }),
    ).toThrow(/duplicate view id "same"/);
  });

  it("discovers the feature modules, and they are valid", () => {
    for (const path of Object.keys(entityViewModules)) {
      expect(path).toMatch(/^\.\.\/[a-z][a-z0-9-]*\/entityViews\.tsx$/);
    }
    expect(() => collectEntityViews(entityViewModules)).not.toThrow();
  });
});
