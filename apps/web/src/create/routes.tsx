import { createRoute, useParams } from "@tanstack/react-router";

import { routePaths } from "../shell/paths";
import type { RouteFactory } from "../shell/registry";
import { CreateChooserPage, CreateTicketPage } from "./CreatePage";

function CreateTicketRoute() {
  const params: { ticketType?: string } = useParams({ strict: false });
  return <CreateTicketPage ticketType={params.ticketType ?? ""} />;
}

/**
 * Registers /create and /create/$ticketType under the shell layout (KN-021).
 */
export const routes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: routePaths.create,
    component: CreateChooserPage,
  }),
  createRoute({
    getParentRoute: () => parent,
    path: routePaths.createTicket,
    component: CreateTicketRoute,
  }),
];
