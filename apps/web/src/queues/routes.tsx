import { createRoute, useParams } from "@tanstack/react-router";

import { routePaths } from "../shell/paths";
import type { RouteFactory } from "../shell/registry";
import { QueuePage } from "./QueuePage";
import { validateQueueSearch } from "./search";

function QueueRoute() {
  const params: { queueId?: string } = useParams({ strict: false });
  return <QueuePage queueId={params.queueId ?? ""} />;
}

/**
 * Registers /queues/$queueId under the shell layout (see apps/web/README.md). The list view's
 * filters and sort are search params, checked with the contract's zod schemas (search.ts);
 * other params such as the entity drawer's `?entity=` pass through.
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: routePaths.queue,
    validateSearch: validateQueueSearch,
    component: QueueRoute,
  }),
];
