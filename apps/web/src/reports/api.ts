import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  assignTicket,
  closeSecurityReport,
  convertSecurityReport,
  schemas,
  transitionTicket,
  type SecurityReportClose,
  type SecurityReportConvert,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
import { callApiDetailed } from "../findings/sharedApi";
import { ticketKey } from "../ticket/queries";

export type Conversion = ReturnType<typeof schemas.ConvertSecurityReportResponse.parse>;

/**
 * Security report triage (KN-016 `convertSecurityReport`, `closeSecurityReport`). Both
 * change the report's state, so the whole ticket page (["ticket", id]) and the activity
 * feed are refreshed afterwards, also after a `409 invalid_transition`.
 */
function useReportMutation<V, R>(ticketId: string, run: (variables: V) => Promise<R>) {
  const queryClient = useQueryClient();
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ticketKey(ticketId) }),
      queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
    ]);
  return useMutation({ mutationFn: run, onSuccess: refresh, onError: refresh });
}

export function useConvertReport(ticketId: string) {
  return useReportMutation(ticketId, (body: SecurityReportConvert) =>
    callApiDetailed(convertSecurityReport(ticketId, body), schemas.ConvertSecurityReportResponse),
  );
}

export function useCloseReport(ticketId: string) {
  return useReportMutation(ticketId, (body: SecurityReportClose) =>
    callApiDetailed(closeSecurityReport(ticketId, body), schemas.CloseSecurityReportResponse),
  );
}

export type PrepareStep = "assign" | "triage";

/**
 * The steps before a triage decision on a report in `new` (each one an audited call of
 * its own): assign it to the caller when nobody has it, and, to convert, move it to
 * `triage`. Stops at the first refusal and returns that step with its error, or null.
 */
export async function prepareReport(
  ticket: { id: string; state: string; assigneeId?: string | null | undefined },
  userId: string,
  needsTriage: boolean,
  onStep: (step: PrepareStep) => void,
): Promise<{ step: PrepareStep; error: unknown } | null> {
  if (ticket.assigneeId == null) {
    onStep("assign");
    const body = { assigneeId: userId };
    try {
      if (!schemas.AssignTicketBody.safeParse(body).success) throw new Error("invalid body");
      await callApiDetailed(assignTicket(ticket.id, body), schemas.AssignTicketResponse);
    } catch (error: unknown) {
      return { step: "assign", error };
    }
  }
  if (needsTriage && ticket.state === "new") {
    onStep("triage");
    const body = { toState: "triage", noteMd: "" };
    try {
      if (!schemas.TransitionTicketBody.safeParse(body).success) throw new Error("invalid body");
      await callApiDetailed(transitionTicket(ticket.id, body), schemas.TransitionTicketResponse);
    } catch (error: unknown) {
      return { step: "triage", error };
    }
  }
  return null;
}

/** Refreshes the ticket page and the feed, for example after a partly done sequence. */
export function useRefreshReport(ticketId: string) {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ticketKey(ticketId) }),
      queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
    ]);
}
