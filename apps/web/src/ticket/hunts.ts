import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  listLakehouseHunts,
  listLakehouseHuntTemplates,
  runLakehouseHunt,
  schemas,
  type LakehouseHuntRequest,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { ApiError, callApi } from "../shell/api";
import { ticketKey } from "./queries";
import type { ContextSection, Ticket } from "./types";

/**
 * Lakehouse hunts of a work item (LY-032): queries and the run mutation. Every response
 * is validated with the generated zod schema (`callApi`), every body before it is sent
 * (NFR-11). A hunt names a template and its typed parameters; the UI never builds SQL.
 */
export type HuntTemplate = ReturnType<typeof schemas.ListLakehouseHuntTemplatesResponseItem.parse>;
export type HuntResult = ReturnType<typeof schemas.RunLakehouseHuntResponse.parse>;

/** `incident_responder` and `analyst_l2` hunt (the API decides anyway). */
const HUNTER_ROLES = new Set(["incident_responder", "analyst_l2"]);
/** Incidents (`SEC-INC`) and threat hunts (`SEC-HUN`) carry hunts. */
const HUNT_TYPES = new Set(["incident", "threat_hunt"]);
export const WINDOW_DAYS = [30, 90, 180, 365] as const;
export type WindowDays = (typeof WINDOW_DAYS)[number];
const DAY_MS = 86_400_000;
const ENTITY_ID = /^[a-z_]+:[^\s/]{1,250}$/;

export function mayHunt(roles: readonly string[] | undefined): boolean {
  return roles !== undefined && roles.some((role) => HUNTER_ROLES.has(role));
}

export function huntsApply(ticket: Pick<Ticket, "type">): boolean {
  return HUNT_TYPES.has(ticket.type);
}

export function huntTemplatesQueryOptions(ticketId: string, enabled: boolean) {
  return queryOptions({
    queryKey: [...ticketKey(ticketId), "lakehouse-hunts", "templates"] as const,
    queryFn: ({ signal }) =>
      callApi(
        listLakehouseHuntTemplates(ticketId, { signal }),
        schemas.ListLakehouseHuntTemplatesResponse,
      ),
    enabled,
    staleTime: 60_000,
  });
}

export function huntsQueryOptions(ticketId: string, enabled: boolean) {
  return queryOptions({
    queryKey: [...ticketKey(ticketId), "lakehouse-hunts"] as const,
    queryFn: ({ signal }) =>
      callApi(listLakehouseHunts(ticketId, { signal }), schemas.ListLakehouseHuntsResponse),
    enabled,
  });
}

/** A request body that fails its contract schema is never sent. */
export class InvalidHuntRequestError extends Error {
  override name = "InvalidHuntRequestError";
}

export function huntRequest(
  template: HuntTemplate,
  entityId: string,
  days: WindowDays,
  now: number,
): LakehouseHuntRequest {
  const body: LakehouseHuntRequest = {
    templateId: template.templateId,
    connectorId: template.connectorId,
    params: {
      entityId,
      since: new Date(now - days * DAY_MS).toISOString(),
      until: new Date(now).toISOString(),
    },
  };
  if (!schemas.RunLakehouseHuntBody.safeParse(body).success) {
    throw new InvalidHuntRequestError("Invalid request body");
  }
  return body;
}

export function useRunHunt(ticketId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: LakehouseHuntRequest) =>
      callApi(runLakehouseHunt(ticketId, body), schemas.RunLakehouseHuntResponse),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: [...ticketKey(ticketId), "lakehouse-hunts"] }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
      ]);
    },
  });
}

const KNOWN_REASONS = new Set([
  "not_a_hunt_work_item",
  "template_not_offered",
  "connector_ambiguous",
  "entity_kind_mismatch",
  "connector_unavailable",
  "result_invalid",
]);

/** The catalog key of a failed hunt: by the contract's reason, else by status. */
export function huntErrorKey(error: unknown): string {
  if (error instanceof InvalidHuntRequestError) return "ticket.hunt.error.invalid";
  if (!(error instanceof ApiError)) return "ticket.hunt.error.failed";
  if (error.reason !== undefined && KNOWN_REASONS.has(error.reason)) {
    return `ticket.hunt.error.${error.reason}`;
  }
  if (error.status === 429) return "ticket.hunt.error.rate_limited";
  if (error.status === 403 || error.status === 404) return "ticket.hunt.error.forbidden";
  if (error.status === 422) return "ticket.hunt.error.invalid";
  return "ticket.hunt.error.failed";
}

function collect(value: unknown, found: Set<string>, depth: number): void {
  if (depth > 8 || found.size >= 200) return;
  if (typeof value === "string") {
    if (ENTITY_ID.test(value)) found.add(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collect(item, found, depth + 1);
    return;
  }
  if (typeof value === "object" && value !== null) {
    for (const item of Object.values(value)) collect(item, found, depth + 1);
  }
}

/** Entity ids of one kind the work item's context names, for the entity picker. */
export function contextEntities(
  sections: readonly ContextSection[] | undefined,
  kind: string,
): string[] {
  const found = new Set<string>();
  for (const section of sections ?? []) collect(section.data, found, 0);
  return [...found].filter((id) => id.startsWith(`${kind}:`)).sort();
}

export function validEntity(entityId: string, kind: string): boolean {
  return ENTITY_ID.test(entityId) && entityId.startsWith(`${kind}:`);
}
