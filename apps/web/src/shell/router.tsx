import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  Outlet,
  type RouterHistory,
  useRouterState,
} from "@tanstack/react-router";

import { Layout } from "./Layout";
import { ErrorPage, HomePage, NotFoundPage } from "./pages";
import { featurePaletteModules, findPalette, type PaletteComponent } from "./palette";
import { routePaths } from "./paths";
import { collectFeatureRoutes, featureRouteModules } from "./registry";
import { RulePage } from "./RulePage";
import { SignedOutPage } from "./SignedOutPage";

/** Available to every route's loader and beforeLoad as `context`. */
export interface RouterContext {
  queryClient: QueryClient;
}

export interface CreateAppRouterOptions {
  queryClient: QueryClient;
  /** Browser history by default; tests pass `createMemoryHistory`. */
  history?: RouterHistory;
  /** Discovered src/<feature>/routes.tsx modules by default. */
  featureModules?: Readonly<Record<string, unknown>>;
  /** Mount the entity drawer host in the layout (default true). */
  entityDrawer?: boolean;
  /** The command palette in the slot: the discovered one by default, `null` for none. */
  palette?: PaletteComponent | null;
}

/** The signed-out page stands alone: the layout's top bar and menu would call the API,
 * and their 401 would send the browser straight back to the IdP (GP-003). */
function useBare(): boolean {
  return useRouterState({ select: (state) => state.location.pathname }) === routePaths.signedOut;
}

export function createAppRouter({
  queryClient,
  history,
  featureModules = featureRouteModules,
  entityDrawer = true,
  palette,
}: CreateAppRouterOptions) {
  const slot = palette === undefined ? findPalette(featurePaletteModules) : (palette ?? undefined);
  function RootLayout() {
    return useBare() ? (
      <Outlet />
    ) : (
      <Layout entityDrawer={entityDrawer} {...(slot === undefined ? {} : { palette: slot })} />
    );
  }
  const rootRoute = createRootRouteWithContext<RouterContext>()({
    component: RootLayout,
    notFoundComponent: NotFoundPage,
    errorComponent: ErrorPage,
  });
  const indexRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: routePaths.home,
    component: HomePage,
  });
  const ruleRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: routePaths.rule,
    component: RulePage,
  });
  const signedOutRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: routePaths.signedOut,
    component: () => <SignedOutPage />,
  });
  const routeTree = rootRoute.addChildren([
    indexRoute,
    ruleRoute,
    signedOutRoute,
    ...collectFeatureRoutes(featureModules, rootRoute),
  ]);
  return createRouter({
    routeTree,
    context: { queryClient },
    defaultPreload: "intent",
    ...(history === undefined ? {} : { history }),
  });
}

export type AppRouter = ReturnType<typeof createAppRouter>;
