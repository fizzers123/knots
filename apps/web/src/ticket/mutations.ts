import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  assignTicket,
  createComment,
  schemas,
  transitionTicket,
  unwatchTicket,
  updateTicket,
  watchTicket,
} from "@vibesoar/contracts-ts";

import { invalidateAccessSessions } from "../access";
import { activityQueryKey } from "../activity";
import { callApi } from "../shell/api";
import { ticketKey } from "./queries";
import type { Priority, Ticket } from "./types";

/**
 * Ticket mutations of the header and the assignment card. Each answers with the updated
 * ticket, which replaces the cached one; the rest of ["ticket", id] and the activity feed
 * are refetched so the system note and SLA clocks show up: every change writes a system
 * note, so the activity feed (VS-034) reloads too. On an error the ticket may have moved on
 * (409 invalid_transition), so the current state is fetched.
 */
function useTicketMutation<V>(ticketId: string, run: (variables: V) => Promise<Ticket>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSuccess: async (ticket) => {
      queryClient.setQueryData(ticketKey(ticketId), ticket);
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: ticketKey(ticketId),
          predicate: (query) => query.queryKey.length > 2,
        }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
      ]);
    },
    onError: async () => {
      await queryClient.invalidateQueries({ queryKey: ticketKey(ticketId), exact: true });
    },
  });
}

export interface TransitionRequest {
  toState: string;
  noteMd?: string;
}

/** Resolving a ticket ends its access sessions on the server (VS-036), so they are refetched. */
export function useTransitionTicket(ticketId: string) {
  const queryClient = useQueryClient();
  return useTicketMutation(ticketId, async (request: string | TransitionRequest) => {
    const { toState, noteMd } = typeof request === "string" ? { toState: request } : request;
    const ticket = await callApi(
      transitionTicket(ticketId, noteMd === undefined ? { toState } : { toState, noteMd }),
      schemas.TransitionTicketResponse,
    );
    void invalidateAccessSessions(queryClient, ticketId);
    return ticket;
  });
}

/** The severity changed, but its reason could not be saved as a comment. */
export class SeverityNoteError extends Error {
  override name = "SeverityNoteError";
}

export interface SeverityChange {
  priority: Priority;
  /**
   * The reason of a downgrade. `updateTicket` has no note field, so it is saved as an
   * internal comment right after the change (one audited write each).
   */
  noteMd?: string;
}

export function useChangeSeverity(ticketId: string) {
  return useTicketMutation(ticketId, async ({ priority, noteMd }: SeverityChange) => {
    const ticket = await callApi(
      updateTicket(ticketId, { priority }),
      schemas.UpdateTicketResponse,
    );
    if (noteMd !== undefined && noteMd.trim() !== "") {
      try {
        await callApi(createComment(ticketId, { textMd: noteMd }), schemas.CreateCommentResponse);
      } catch {
        throw new SeverityNoteError("severity changed, note not saved");
      }
    }
    return ticket;
  });
}

export function useAssignTicket(ticketId: string) {
  return useTicketMutation(ticketId, (assigneeId: string) =>
    callApi(assignTicket(ticketId, { assigneeId }), schemas.AssignTicketResponse),
  );
}

/**
 * Watch (`true`) or stop watching (`false`) the work item (KN-011, AN-063). Each change is
 * one audited write with its system note; the "Watching" queue's count reloads too.
 */
export function useWatchTicket(ticketId: string) {
  const queryClient = useQueryClient();
  return useTicketMutation(ticketId, async (watch: boolean) => {
    const ticket = watch
      ? await callApi(watchTicket(ticketId), schemas.WatchTicketResponse)
      : await callApi(unwatchTicket(ticketId), schemas.UnwatchTicketResponse);
    void queryClient.invalidateQueries({ queryKey: ["queues"] });
    return ticket;
  });
}

/** "Resolve…" stopped: `done` steps were saved, `failed` was refused with `cause`. */
export class ResolveStepError extends Error {
  override name = "ResolveStepError";
  constructor(
    readonly done: readonly string[],
    readonly failed: string,
    override readonly cause: unknown,
  ) {
    super("resolve stopped");
  }
}

export interface ResolveRequest {
  /** The remaining states in order, from `resolvePath`. */
  path: readonly string[];
  /** Saved with the last step (the resolution). */
  noteMd?: string;
}

/**
 * Runs the remaining transitions one by one: each is its own audited API call with its
 * own system note. It stops at the first refusal; the steps before it stay saved.
 */
export function useResolveTicket(ticketId: string) {
  const queryClient = useQueryClient();
  const refresh = async () => {
    void invalidateAccessSessions(queryClient, ticketId);
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ticketKey(ticketId) }),
      queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
    ]);
  };
  return useMutation({
    mutationFn: async ({ path, noteMd }: ResolveRequest) => {
      const done: string[] = [];
      let ticket: Ticket | undefined;
      for (const [index, toState] of path.entries()) {
        const last = index === path.length - 1;
        try {
          ticket = await callApi(
            transitionTicket(
              ticketId,
              last && noteMd !== undefined && noteMd.trim() !== ""
                ? { toState, noteMd }
                : { toState },
            ),
            schemas.TransitionTicketResponse,
          );
        } catch (error) {
          throw new ResolveStepError(done, toState, error);
        }
        queryClient.setQueryData(ticketKey(ticketId), ticket);
        done.push(toState);
      }
      return ticket;
    },
    onSettled: refresh,
  });
}
