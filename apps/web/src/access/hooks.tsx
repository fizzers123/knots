import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

import { accessSessionsQueryKey, accessSessionsQueryOptions, connect, end, extend } from "./api";
import {
  DEFAULT_POLL_INTERVALS,
  upsertSession,
  type AccessSession,
  type PollIntervals,
} from "./sessions";

const PollContext = createContext<PollIntervals>(DEFAULT_POLL_INTERVALS);

/** Overrides the poll intervals below it (tests, or a slower rail). */
export function AccessPollingProvider({
  intervals,
  children,
}: {
  intervals: PollIntervals;
  children: ReactNode;
}) {
  return <PollContext.Provider value={intervals}>{children}</PollContext.Provider>;
}

/**
 * Sessions of a ticket. Polls while a session is in progress or active, so live step
 * progress and an end by ticket resolution show up without a reload. Every component
 * of this folder shares this one query per ticket.
 */
export function useAccessSessions(ticketId: string) {
  return useQuery(accessSessionsQueryOptions(ticketId, useContext(PollContext)));
}

/** Call after something that may end sessions, for example a ticket transition. */
export function invalidateAccessSessions(queryClient: QueryClient, ticketId: string) {
  return queryClient.invalidateQueries({ queryKey: accessSessionsQueryKey(ticketId) });
}

function useStoreSession(ticketId: string) {
  const queryClient = useQueryClient();
  return (session: AccessSession) => {
    queryClient.setQueryData<AccessSession[]>(accessSessionsQueryKey(ticketId), (old) =>
      upsertSession(old, session),
    );
    void invalidateAccessSessions(queryClient, ticketId);
  };
}

export function useConnect(ticketId: string) {
  const store = useStoreSession(ticketId);
  return useMutation({
    mutationFn: (request: { targetEntityId: string; role?: string }) =>
      connect({ ticketId, ...request }),
    onSuccess: store,
  });
}

export function useExtend(ticketId: string) {
  const store = useStoreSession(ticketId);
  return useMutation({
    mutationFn: ({ sessionId, minutes }: { sessionId: string; minutes: number }) =>
      extend(sessionId, minutes),
    onSuccess: store,
  });
}

export function useEnd(ticketId: string) {
  const store = useStoreSession(ticketId);
  return useMutation({ mutationFn: (sessionId: string) => end(sessionId), onSuccess: store });
}

/** The current time, updated every `intervalMs` while mounted (for countdowns). */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}
