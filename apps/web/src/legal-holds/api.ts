import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  addLegalHoldTask,
  confirmLegalHoldTask,
  decideLegalHoldRelease,
  listLegalHolds,
  orderLegalHold,
  requestLegalHoldRelease,
  schemas,
  type LegalHoldCreate,
  type LegalHoldReleaseDecision,
  type LegalHoldReleaseRequest,
  type LegalHoldStatus,
  type LegalHoldTaskConfirm,
  type LegalHoldTaskCreate,
} from "@vibesoar/contracts-ts";

import { callInsider } from "../insider/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type HoldPage = Parsed<typeof schemas.ListLegalHoldsResponse>;
export type LegalHold = HoldPage["items"][number];
export type HoldTask = NonNullable<LegalHold["tasks"]>[number];

function checked<T>(schema: { parse: (input: unknown) => unknown }, body: T): T {
  schema.parse(body);
  return body;
}

/**
 * Query options and mutations of the legal hold pages (AN-025, ADR 0029 IR7, on AN-024's
 * routes). Every response is validated with the generated zod schema, every request body
 * with the generated body schema before it is sent (NFR-11). A refusal keeps only its code
 * and its vetted reason (`callInsider`'s error), never its text.
 */
export const holdKeys = {
  /** Every hold query: a mutation refreshes all of them. */
  all: ["legal-holds"] as const,
  ofTicket: (ticketId: string) => ["legal-holds", "ticket", ticketId] as const,
  list: (status: readonly LegalHoldStatus[]) => ["legal-holds", "list", status] as const,
};

/** The holds of one ticket (`legal_counsel`, `auditor`; one audit record per hold read). */
export function ticketHoldsQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: holdKeys.ofTicket(ticketId),
    queryFn: ({ signal }) =>
      callInsider(
        listLegalHolds({ ticketId, limit: 50 }, { signal }),
        schemas.ListLegalHoldsResponse,
      ),
  });
}

export function holdsQueryOptions(status: readonly LegalHoldStatus[]) {
  return queryOptions({
    queryKey: holdKeys.list(status),
    queryFn: ({ signal }) =>
      callInsider(
        listLegalHolds({ status: [...status], limit: 200 }, { signal }),
        schemas.ListLegalHoldsResponse,
      ),
  });
}

/**
 * A hold mutation refreshes every hold list, the hold banner of a held ticket and an
 * insider case's hold list.
 */
function useHoldMutation<V, R>(run: (vars: V) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSettled: async () => {
      await client.invalidateQueries({ queryKey: holdKeys.all });
      await client.invalidateQueries({ queryKey: ["ticket"] });
      await client.invalidateQueries({ queryKey: ["insider"] });
    },
  });
}

export function useOrderHold() {
  return useHoldMutation((body: LegalHoldCreate) =>
    callInsider(
      orderLegalHold(checked(schemas.OrderLegalHoldBody, body)),
      schemas.OrderLegalHoldResponse,
    ),
  );
}

export function useAddTask(holdId: string) {
  return useHoldMutation((body: LegalHoldTaskCreate) =>
    callInsider(
      addLegalHoldTask(holdId, checked(schemas.AddLegalHoldTaskBody, body)),
      schemas.AddLegalHoldTaskResponse,
    ),
  );
}

export function useConfirmTask(holdId: string) {
  return useHoldMutation(({ taskId, body }: { taskId: string; body: LegalHoldTaskConfirm }) =>
    callInsider(
      confirmLegalHoldTask(holdId, taskId, checked(schemas.ConfirmLegalHoldTaskBody, body)),
      schemas.ConfirmLegalHoldTaskResponse,
    ),
  );
}

export function useRequestRelease(holdId: string) {
  return useHoldMutation((body: LegalHoldReleaseRequest) =>
    callInsider(
      requestLegalHoldRelease(holdId, checked(schemas.RequestLegalHoldReleaseBody, body)),
      schemas.RequestLegalHoldReleaseResponse,
    ),
  );
}

export function useDecideRelease(holdId: string) {
  return useHoldMutation((body: LegalHoldReleaseDecision) =>
    callInsider(
      decideLegalHoldRelease(holdId, checked(schemas.DecideLegalHoldReleaseBody, body)),
      schemas.DecideLegalHoldReleaseResponse,
    ),
  );
}
