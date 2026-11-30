import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import {
  createComment,
  listActivity,
  previewMarkdown,
  schemas,
  type ActivityFilter,
  type AttachmentUpload,
  type CommentCreate,
} from "@vibesoar/contracts-ts";

import { ApiError, callApi } from "../shell/api";

export type ActivityEntry = ReturnType<typeof schemas.CreateCommentResponse.parse>;
export type ActivityPage = ReturnType<typeof schemas.ListActivityResponse.parse>;
/** A comment's stored file as the feed receives it (validated `CommentAttachment`). */
export type StoredAttachment = NonNullable<ActivityEntry["attachments"]>[number];

export const ACTIVITY_PAGE_SIZE = 50;
/** Same limit as `CommentCreate.textMd` and `MarkdownPreviewRequest.textMd`. */
export const MARKDOWN_MAX_LENGTH = 20_000;

/**
 * Prefix of every activity query for a ticket; invalidate it after a write. Every query
 * and call of this module validates its response with the generated zod schema through
 * callApi (NFR-11).
 */
export function activityQueryKey(ticketId: string) {
  return ["activity", ticketId] as const;
}

/** The first page has no cursor: the parameter is left out (it is never null). */
function cursorParam(pageParam: string | null): { cursor?: string } {
  return pageParam === null ? {} : { cursor: pageParam };
}

export function activityQueryOptions(ticketId: string, filter: ActivityFilter) {
  return infiniteQueryOptions({
    queryKey: [...activityQueryKey(ticketId), filter] as const,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      callApi(
        listActivity(
          ticketId,
          {
            filter,
            limit: ACTIVITY_PAGE_SIZE,
            ...cursorParam(pageParam),
          },
          { signal },
        ),
        schemas.ListActivityResponse,
      ),
    getNextPageParam: (page: ActivityPage) => page.nextCursor ?? undefined,
  });
}

/**
 * The server's rendering of `textMd` for this reader, byte for byte what it stores for
 * a comment with the same text (VS-014).
 */
export function previewQueryOptions(textMd: string, ticketId: string | null) {
  return queryOptions({
    queryKey: ["markdownPreview", ticketId, textMd] as const,
    queryFn: ({ signal }) =>
      callApi(previewMarkdown({ textMd, ticketId }, { signal }), schemas.PreviewMarkdownResponse),
    staleTime: 60_000,
  });
}

/**
 * A comment body the contract accepts: `attachments` only when there are files, so a
 * comment without files is sent exactly as before ADR 0023. A body the contract refuses
 * never leaves the browser (`ApiError` with code `invalid_request`).
 */
export function commentBody(
  textMd: string,
  attachments: readonly AttachmentUpload[] = [],
  visibility?: CommentCreate["visibility"],
): CommentCreate {
  const body: CommentCreate = {
    textMd,
    ...(visibility === undefined ? {} : { visibility }),
    ...(attachments.length === 0 ? {} : { attachments: [...attachments] }),
  };
  if (!schemas.CreateCommentBody.safeParse(body).success) {
    throw new ApiError("invalid_response", 0, "invalid_request");
  }
  return body;
}

export function postComment(
  ticketId: string,
  textMd: string,
  attachments: readonly AttachmentUpload[] = [],
): Promise<ActivityEntry> {
  return callApi(
    createComment(ticketId, commentBody(textMd, attachments)),
    schemas.CreateCommentResponse,
  );
}
