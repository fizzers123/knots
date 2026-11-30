import { createRoute, redirect, useParams, useSearch } from "@tanstack/react-router";

import { LegacyRedirect } from "../capabilities/Redirect";
import { capabilityRoutePaths } from "../capabilities/paths";
import type { RouteFactory } from "../shell/registry";
import { DiffPage } from "./DiffPage";
import { FlowPage } from "./FlowPage";
import { FLOW_ID_RE, flowRoutePaths, parseVersion, validateDiffSearch } from "./paths";
import { VersionPage } from "./VersionPage";

function flowIdOf(value: unknown): string | undefined {
  return typeof value === "string" && FLOW_ID_RE.test(value) ? value : undefined;
}

function FlowRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  return <LegacyRedirect target={{ flowId: flowIdOf(params.flowId) }} fallback={<FlowPage />} />;
}

function VersionRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  const version = parseVersion(params.version);
  return (
    <LegacyRedirect
      target={{
        flowId: flowIdOf(params.flowId),
        version,
        view: version === undefined ? undefined : "version",
      }}
      fallback={<VersionPage />}
    />
  );
}

function DiffRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  const search: Record<string, unknown> = useSearch({ strict: false });
  return (
    <LegacyRedirect
      target={{
        flowId: flowIdOf(params.flowId),
        view: "diff",
        search: { from: search.from, to: search.to },
      }}
      fallback={<DiffPage />}
    />
  );
}

/**
 * The old flows URLs (NB-070, ADR 0021 section 8). Flows are notebooks of their capability
 * now: the list goes to Platform › Capabilities, one flow (its versions and its diff) to the
 * notebook that continues it (`capabilities/Redirect.tsx`). A flow without a notebook
 * (ingest, correlate, route) keeps its page here.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: flowRoutePaths.list,
    beforeLoad: () => {
      throw redirect({ to: capabilityRoutePaths.list, replace: true });
    },
  }),
  createRoute({ getParentRoute: () => parent, path: flowRoutePaths.flow, component: FlowRedirect }),
  createRoute({
    getParentRoute: () => parent,
    path: flowRoutePaths.version,
    component: VersionRedirect,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: flowRoutePaths.diff,
    validateSearch: validateDiffSearch,
    component: DiffRedirect,
  }),
];
