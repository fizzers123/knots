import type { AnyRoute } from "@tanstack/react-router";

/**
 * Feature route discovery. Every src/<feature>/routes.tsx exports
 * `routes: RouteFactory`; the shell mounts the returned routes under its layout.
 * Feature issues therefore never edit the shell.
 *
 * Receives the shell's root (layout) route; returns routes whose parent it is.
 */
export type RouteFactory = (parent: AnyRoute) => readonly AnyRoute[];

export class RouteRegistryError extends Error {
  override name = "RouteRegistryError";
}

/** Paths the shell itself defines; features may not register them. */
export const SHELL_PATHS: readonly string[] = ["/", "/rules/$ruleNumber"];

const RESERVED = new Set(["shell", "i18n", "styles"]);

/** `../queues/routes.tsx` becomes `queues`. */
export function featureNameFromRoutesPath(path: string): string {
  const match = /(?:^|\/)([a-z][a-z0-9-]*)\/routes\.tsx$/.exec(path);
  if (match?.[1] === undefined) {
    throw new RouteRegistryError(`Cannot derive a feature name from ${path}`);
  }
  return match[1];
}

function routePath(route: AnyRoute): string | undefined {
  const options: unknown = route.options;
  if (typeof options === "object" && options !== null && "path" in options) {
    const path = (options as { path: unknown }).path;
    return typeof path === "string" ? path : undefined;
  }
  return undefined;
}

function normalise(path: string): string {
  const withSlash = path.startsWith("/") ? path : `/${path}`;
  return withSlash.length > 1 ? withSlash.replace(/\/+$/, "") : withSlash;
}

/**
 * Calls every feature's `routes(parent)` in folder order and validates the result:
 * a missing or non-function export, a route that is not a child of `parent`, a route
 * without a path, or a path registered twice (or "/") throws `RouteRegistryError`
 * naming the feature file.
 */
export function collectFeatureRoutes(
  modules: Readonly<Record<string, unknown>>,
  parent: AnyRoute,
): AnyRoute[] {
  const owners = new Map<string, string>(SHELL_PATHS.map((path) => [path, "shell"]));
  const routes: AnyRoute[] = [];
  for (const file of Object.keys(modules).sort()) {
    const feature = featureNameFromRoutesPath(file);
    if (RESERVED.has(feature)) {
      throw new RouteRegistryError(`${file}: "${feature}" is not a feature folder`);
    }
    const module = modules[file];
    const factory: unknown =
      typeof module === "object" && module !== null && "routes" in module
        ? (module as { routes: unknown }).routes
        : undefined;
    if (typeof factory !== "function") {
      throw new RouteRegistryError(`${file} must export \`routes\` (RouteFactory)`);
    }
    const created: unknown = (factory as RouteFactory)(parent);
    if (!Array.isArray(created)) {
      throw new RouteRegistryError(`${file}: routes() must return an array of routes`);
    }
    for (const route of created as AnyRoute[]) {
      const getParent: unknown = (route.options as { getParentRoute?: unknown } | undefined)
        ?.getParentRoute;
      if (typeof getParent !== "function" || getParent() !== parent) {
        throw new RouteRegistryError(`${file}: every route must use the parent passed to routes()`);
      }
      const raw = routePath(route);
      if (raw === undefined) {
        throw new RouteRegistryError(`${file}: top-level feature routes need a path`);
      }
      const path = normalise(raw);
      if (path === "/") {
        throw new RouteRegistryError(`${file}: "/" belongs to the shell`);
      }
      const owner = owners.get(path);
      if (owner !== undefined) {
        throw new RouteRegistryError(`${file}: path "${path}" is already registered by ${owner}`);
      }
      owners.set(path, feature);
      routes.push(route);
    }
  }
  return routes;
}

/** Every src/<feature>/routes.tsx, discovered at build time. */
export const featureRouteModules: Readonly<Record<string, unknown>> = import.meta.glob(
  "../*/routes.tsx",
  { eager: true },
);
