import { queryOptions } from "@tanstack/react-query";
import {
  getEntityNeighbourhood,
  getService,
  getTicketServices,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";

/**
 * Query options for the inventory views. Every response is validated by callApi with the
 * generated zod schema (NFR-11).
 */
export type TicketServices = ReturnType<typeof schemas.GetTicketServicesResponse.parse>;
export type HostContext = NonNullable<TicketServices["hosts"]>[number];
export type ServiceDetail = ReturnType<typeof schemas.GetServiceResponse.parse>;
export type Service = ServiceDetail["service"];
export type ServiceInstance = NonNullable<ServiceDetail["instances"]>[number];
export type ServiceOwner = ServiceDetail["owner"];
export type Environment = ServiceInstance["environment"];
export type Criticality = Service["criticality"];
export type InventoryStatus = TicketServices["status"];
export type Neighbourhood = ReturnType<typeof schemas.GetEntityNeighbourhoodResponse.parse>;

/**
 * Under the ticket page's prefix `["ticket", id]`, so its mutations refresh the panel
 * together with the rest of the work item.
 */
export function ticketServicesQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: ["ticket", ticketId, "services"] as const,
    queryFn: ({ signal }) =>
      callApi(getTicketServices(ticketId, { signal }), schemas.GetTicketServicesResponse),
    staleTime: 60_000,
  });
}

export function serviceQueryOptions(serviceId: string) {
  return queryOptions({
    queryKey: ["inventory", "service", serviceId] as const,
    queryFn: ({ signal }) => callApi(getService(serviceId, { signal }), schemas.GetServiceResponse),
    staleTime: 60_000,
  });
}

/** Same key as the entity drawer's neighbourhood, so both share one request. */
export function neighbourhoodQueryOptions(entityId: string) {
  return queryOptions({
    queryKey: ["entities", "neighbourhood", entityId] as const,
    queryFn: ({ signal }) =>
      callApi(
        getEntityNeighbourhood(
          encodeURIComponent(entityId).replace(/%3A/gi, ":"),
          { depth: 1 },
          { signal },
        ),
        schemas.GetEntityNeighbourhoodResponse,
      ),
  });
}
