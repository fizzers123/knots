import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";

import { apiUrl, server } from "../../shell/test/server";
import { serveTicketStory, ticket as incident } from "../../ticket/test/fixtures";
import type { Ticket } from "../../ticket/types";

export const REQUEST_ID = "FW-REQ-31402";
export const REQUEST_TITLE = "Finance clients to Srv-Finance SMB";

export const request: Ticket = schemas.GetTicketResponse.parse({
  ...incident,
  id: REQUEST_ID,
  type: "firewall_request",
  title: REQUEST_TITLE,
  descriptionMd: "Finance staff need SMB access to FS-ZH01.",
  state: "implemented",
  priority: "medium",
  classification: "internal",
  assignmentGroupId: "network-security",
  assigneeId: "msteiner",
  requesterId: "rhuber",
  createdAt: "2022-03-14T09:00:00Z",
  updatedAt: "2022-03-16T10:00:00Z",
  slaPolicyId: null,
  sla: [],
});

/**
 * Work items for the side peek tests (RD-011): the request FW-REQ-31402 that created rule
 * #88, next to the incident SEC-INC-48213 of the ticket tests. All names and ids are
 * fictional.
 *
 * Serves the incident story and the request (with an empty context).
 */
export function serveWorkItems(overrides: { request?: Ticket } = {}) {
  serveTicketStory();
  serveTicketStory({ ticket: overrides.request ?? request, sections: [] });
}

/** The API refuses the work item, as it does for a person without need to know. */
export function refuse(ticketId: string, status: 403 | 404) {
  server.use(
    http.get(apiUrl(`/tickets/${ticketId}`), () =>
      HttpResponse.json(
        { code: status === 403 ? "forbidden" : "not_found", message: "refused" },
        { status },
      ),
    ),
  );
}
