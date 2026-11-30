import { createRootRoute, createRoute, type AnyRoute } from "@tanstack/react-router";
import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  collectFeatureRoutes,
  featureNameFromRoutesPath,
  featureRouteModules,
  RouteRegistryError,
  type RouteFactory,
} from "./registry";
import { renderApp } from "./test/render";

function QueuePage() {
  return <h1>Queue page from a feature</h1>;
}

const queuesFeature: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: "/queues/$queueId", component: QueuePage }),
];

const page =
  (path: string): RouteFactory =>
  (parent) => [createRoute({ getParentRoute: () => parent, path, component: QueuePage })];

describe("collectFeatureRoutes", () => {
  const parent = createRootRoute();

  it("collects routes from every feature module in folder order", () => {
    const routes = collectFeatureRoutes(
      {
        "../ticket/routes.tsx": { routes: page("/tickets/$ticketId") },
        "../queues/routes.tsx": { routes: queuesFeature },
      },
      parent,
    );
    expect(routes.map((r) => (r.options as { path: string }).path)).toEqual([
      "/queues/$queueId",
      "/tickets/$ticketId",
    ]);
  });

  it("derives the feature name from the file path", () => {
    expect(featureNameFromRoutesPath("../entities/routes.tsx")).toBe("entities");
    expect(() => featureNameFromRoutesPath("../entities/index.tsx")).toThrow(RouteRegistryError);
  });

  it.each<[string, Record<string, unknown>, RegExp]>([
    ["no routes export", { "../queues/routes.tsx": { other: 1 } }, /must export `routes`/],
    ["a non-function export", { "../queues/routes.tsx": { routes: [] } }, /must export/],
    [
      "a factory that returns no array",
      { "../queues/routes.tsx": { routes: () => "x" } },
      /must return an array/,
    ],
    [
      "a route with a foreign parent",
      {
        "../queues/routes.tsx": {
          routes: () => {
            const other = createRootRoute();
            return [createRoute({ getParentRoute: () => other, path: "/x" })];
          },
        },
      },
      /use the parent/,
    ],
    [
      "a pathless route",
      {
        "../queues/routes.tsx": {
          routes: (p: AnyRoute) => [createRoute({ getParentRoute: () => p, id: "layout" })],
        },
      },
      /need a path/,
    ],
    [
      "the shell's home path",
      { "../queues/routes.tsx": { routes: page("/") } },
      /belongs to the shell/,
    ],
    [
      "a path claimed by two features",
      {
        "../queues/routes.tsx": { routes: page("/queues/$queueId") },
        "../ticket/routes.tsx": { routes: page("queues/$queueId/") },
      },
      /already registered by queues/,
    ],
    [
      "a reserved folder",
      { "../shell/routes.tsx": { routes: page("/shell") } },
      /not a feature folder/,
    ],
  ])("rejects %s", (_name, modules, error) => {
    expect(() => collectFeatureRoutes(modules, parent)).toThrow(error);
  });

  it("accepts every discovered src/<feature>/routes.tsx", () => {
    for (const path of Object.keys(featureRouteModules)) {
      expect(path).toMatch(/^\.\.\/[a-z][a-z0-9-]*\/routes\.tsx$/);
    }
    expect(() => collectFeatureRoutes(featureRouteModules, parent)).not.toThrow();
  });
});

describe("feature routes in the shell", () => {
  it("renders a feature route inside the shell layout", async () => {
    const { router } = await renderApp("/queues/soc-l2", {
      featureModules: { "../queues/routes.tsx": { routes: queuesFeature } },
    });
    expect(await screen.findByRole("heading", { name: "Queue page from a feature" })).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Main navigation" })).toBeTruthy();
    expect(screen.getByRole("search")).toBeTruthy();
    await waitFor(() => expect(router.state.location.pathname).toBe("/queues/soc-l2"));
  });

  it("shows page not found for a feature path nobody registered", async () => {
    await renderApp("/queues/soc-l2", { featureModules: {} });
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe("Page not found");
  });

  it("refuses to start with a broken feature module", async () => {
    await expect(
      renderApp("/", { featureModules: { "../queues/routes.tsx": {} } }),
    ).rejects.toThrow(RouteRegistryError);
  });
});
