import { createRoute, redirect, useParams, useSearch } from "@tanstack/react-router";

import { LegacyRedirect } from "../capabilities/Redirect";
import { capabilityRoutePaths } from "../capabilities/paths";
import type { RouteFactory } from "../shell/registry";
import { ActionPage } from "./ActionPage";
import { ConnectorPage } from "./ConnectorPage";
import { EvidencePage } from "./EvidencePage";
import {
  actionIdOf,
  connectorIdOf,
  connectorRoutePaths,
  validateVersionSearch,
  versionOf,
} from "./paths";
import { VersionPage } from "./VersionPage";

function ConnectorRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  return (
    <LegacyRedirect
      target={{ connectorId: connectorIdOf(params.connectorId) }}
      fallback={<ConnectorPage />}
    />
  );
}

function VersionRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  const search: Record<string, unknown> = useSearch({ strict: false });
  const version = versionOf(params.version);
  return (
    <LegacyRedirect
      target={{
        connectorId: connectorIdOf(params.connectorId),
        version,
        view: version === undefined ? undefined : "version",
        search: { against: search.against },
      }}
      fallback={<VersionPage />}
    />
  );
}

function EvidenceRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  const version = versionOf(params.version);
  return (
    <LegacyRedirect
      target={{
        connectorId: connectorIdOf(params.connectorId),
        version,
        view: version === undefined ? undefined : "evidence",
      }}
      fallback={<EvidencePage />}
    />
  );
}

/** An id that breaks its pattern is never asked for: the old page says "Not found". */
function ActionRedirect() {
  const params: Record<string, unknown> = useParams({ strict: false });
  const connectorId = connectorIdOf(params.connectorId);
  const actionId = actionIdOf(params.actionId);
  if (connectorId === undefined || actionId === undefined) return <ActionPage />;
  return (
    <LegacyRedirect target={{ connectorId, actionId, view: "action" }} fallback={<ActionPage />} />
  );
}

/**
 * The old connector URLs (NB-070, ADR 0021 section 8). A connector is the Bronze notebooks
 * of its source now: the list goes to Platform › Capabilities, one connector (its
 * versions, evidence and actions) to the notebook that continues it
 * (`capabilities/Redirect.tsx`). A code connector (CyberArk, Entra PIM, the portal) keeps
 * its page here.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: connectorRoutePaths.list,
    beforeLoad: () => {
      throw redirect({ to: capabilityRoutePaths.list, replace: true });
    },
  }),
  createRoute({
    getParentRoute: () => parent,
    path: connectorRoutePaths.connector,
    component: ConnectorRedirect,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: connectorRoutePaths.version,
    validateSearch: validateVersionSearch,
    component: VersionRedirect,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: connectorRoutePaths.evidence,
    component: EvidenceRedirect,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: connectorRoutePaths.action,
    component: ActionRedirect,
  }),
];
