import { createRoute, useParams } from "@tanstack/react-router";

import type { RouteFactory } from "../../shell/registry";
import { renderApp } from "../../shell/test/render";
import { ActivityFeed } from "../ActivityFeed";

let canComment = true;

function TicketPage() {
  const { ticketId } = useParams({ strict: false });
  const id = ticketId ?? "";
  return (
    <div>
      <h1 data-testid="ticket-title">{id}</h1>
      <ActivityFeed key={id} ticketId={id} canComment={canComment} />
    </div>
  );
}

function EntityPage() {
  const { entityId } = useParams({ strict: false });
  return <h1 data-testid="entity-title">{entityId}</h1>;
}

/**
 * Test-only routes that host the feed the way the ticket page (VS-032) will, plus an
 * entity page to check that reference links route inside the app.
 */
const routes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: "/tickets/$ticketId", component: TicketPage }),
  createRoute({ getParentRoute: () => parent, path: "/entities/$entityId", component: EntityPage }),
];

export function renderFeed(ticketId = "SEC-INC-48213", options: { canComment?: boolean } = {}) {
  canComment = options.canComment ?? true;
  return renderApp(`/tickets/${ticketId}`, {
    featureModules: { "../activity-harness/routes.tsx": { routes } },
  });
}
