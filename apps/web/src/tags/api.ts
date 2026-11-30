import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  addTicketTag,
  createTag,
  listTags,
  removeTicketTag,
  schemas,
  updateTag,
  type TagCreate,
  type TagUpdate,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { ApiError, callApi } from "../shell/api";
import { ticketKey } from "../ticket/queries";
import type { Tag } from "./model";

export type TaggedTicket = ReturnType<typeof schemas.AddTicketTagResponse.parse>;

/** A request body that fails its contract schema is never sent. */
export class InvalidTagRequestError extends Error {
  override name = "InvalidTagRequestError";
}

function checked<T>(schema: { safeParse(input: unknown): { success: boolean } }, body: T): T {
  if (!schema.safeParse(body).success) throw new InvalidTagRequestError("Invalid request body");
  return body;
}

/**
 * Queries and mutations of the tags (LV-014 routes). Every response is validated with the
 * generated zod schema through `callApi`, every body before it is sent (NFR-11). Error
 * bodies are reduced to their contract code and `details.reason`; text never reaches the UI.
 */
export const tagsQueryKey = ["tags"] as const;

/**
 * The whole catalog, inactive team tags included: they stay on work items and need their
 * label. The picker and the filters choose from it (`addableTags`, `filterableTags`).
 */
export const tagsQueryOptions = queryOptions({
  queryKey: [...tagsQueryKey, "catalog"] as const,
  queryFn: ({ signal }): Promise<Tag[]> =>
    callApi(listTags({ includeInactive: true }, { signal }), schemas.ListTagsResponse),
  staleTime: 5 * 60_000,
});

/**
 * A tag change answers the updated work item: it replaces the cached one, and the activity
 * feed ("R. Keller added the tag …") and every list reload.
 */
function useTicketTagMutation(ticketId: string, run: (tagId: string) => Promise<TaggedTicket>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSuccess: async (ticket) => {
      queryClient.setQueryData(ticketKey(ticketId), ticket);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
        queryClient.invalidateQueries({ queryKey: ["queues"] }),
      ]);
    },
    onError: async () => {
      await queryClient.invalidateQueries({ queryKey: ticketKey(ticketId), exact: true });
    },
  });
}

export function useAddTicketTag(ticketId: string) {
  return useTicketTagMutation(ticketId, (tagId) =>
    callApi(
      addTicketTag(ticketId, checked(schemas.AddTicketTagBody, { tagId })),
      schemas.AddTicketTagResponse,
    ),
  );
}

export function useRemoveTicketTag(ticketId: string) {
  return useTicketTagMutation(ticketId, (tagId) =>
    callApi(removeTicketTag(ticketId, tagId), schemas.RemoveTicketTagResponse),
  );
}

function useCatalogMutation<V>(run: (variables: V) => Promise<Tag>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSettled: () => queryClient.invalidateQueries({ queryKey: tagsQueryKey }),
  });
}

export function useCreateTag() {
  return useCatalogMutation((body: TagCreate) =>
    callApi(createTag(checked(schemas.CreateTagBody, body)), schemas.CreateTagResponse),
  );
}

export function useUpdateTag() {
  return useCatalogMutation(({ tagId, body }: { tagId: string; body: TagUpdate }) =>
    callApi(updateTag(tagId, checked(schemas.UpdateTagBody, body)), schemas.UpdateTagResponse),
  );
}

/** Catalog key explaining a failed tags request, from the code and `details.reason` only. */
export function tagErrorKey(error: unknown): string {
  if (error instanceof InvalidTagRequestError) return "tags.error.invalid";
  if (!(error instanceof ApiError)) return "tags.error.failed";
  switch (error.reason ?? error.code) {
    case "system_tag":
      return "tags.error.systemTag";
    case "tag_unknown":
      return "tags.error.unknown";
    case "tag_inactive":
      return "tags.error.inactive";
    case "too_many_tags":
      return "tags.error.tooMany";
    case "rate_limited":
      return "tags.error.rateLimited";
    default:
      break;
  }
  if (error.kind === "invalid_response") return "tags.error.invalidResponse";
  if (error.status === 403) return "tags.error.forbidden";
  if (error.status === 404) return "tags.error.notFound";
  if (error.status === 409) return "tags.error.conflict";
  if (error.status === 422) return "tags.error.invalid";
  if (error.status === 429) return "tags.error.rateLimited";
  return "tags.error.failed";
}
