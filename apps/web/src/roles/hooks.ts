import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { meQueryOptions, refreshForRoles, type Session } from "../home/queries";
import { activeRoles, droppedRoles, nextExpiry, roleSetKey, type RoleName } from "./model";

/**
 * `Date.now()`, updated every `intervalMs` (the countdown shows minutes): the clock of the
 * countdown (LV-041). `useRoleChanges` below is the watch on the role set.
 */
export function useNow(intervalMs = 15_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}

/** Longest delay `setTimeout` keeps (about 24.8 days). */
const MAX_DELAY = 2_147_483_647;
/** After the expiry, ask again this much later if the API still lists the role. */
const RETRY_MS = 5_000;
const RETRIES = 3;

/**
 * At the moment the first time-boxed role ends, ask the API for the session again: the
 * server has dropped the role by then (it checks every request), so the menu and every
 * view follow without a reload. A second later than the expiry, so the clocks agree.
 */
export function useExpiryRefetch(session: Session | undefined): void {
  const queryClient = useQueryClient();
  const at = session === undefined ? undefined : nextExpiry(session);
  useEffect(() => {
    if (at === undefined) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let tries = 0;
    const schedule = (delay: number) => {
      timer = setTimeout(
        () => {
          void queryClient.invalidateQueries({ queryKey: meQueryOptions.queryKey }).then(() => {
            const latest = queryClient.getQueryData<Session>(meQueryOptions.queryKey);
            const still = latest === undefined ? undefined : nextExpiry(latest);
            tries += 1;
            if (still === at && tries < RETRIES) schedule(RETRY_MS);
          });
        },
        Math.min(MAX_DELAY, Math.max(0, delay)),
      );
    };
    schedule(at - Date.now() + 1000);
    return () => {
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [at, queryClient]);
}

export type RoleChange =
  | { kind: "added"; roles: RoleName[] }
  | { kind: "expired"; roles: RoleName[] }
  | { kind: "dropped"; roles: RoleName[] };

function describe(before: Session, after: Session): RoleChange | undefined {
  const dropped = droppedRoles(before, after);
  if (dropped.length > 0) {
    const soon = Date.now() + 2_000;
    const expired = dropped.every((role) => {
      const was = activeRoles(before).find((active) => active.role === role);
      return was !== undefined && was.source !== "always" && Date.parse(was.expiresAt) <= soon;
    });
    return { kind: expired ? "expired" : "dropped", roles: dropped };
  }
  const added = droppedRoles(after, before);
  return added.length > 0 ? { kind: "added", roles: added } : undefined;
}

/**
 * Notices every change of the active roles, whoever caused it (this window, another
 * window of the same person, the time box, the identity provider), refreshes all views
 * and reports what changed for the announcement. It adjusts its state to a new role set
 * while rendering (React's "previous props" pattern).
 */
export function useRoleChanges(session: Session | undefined): RoleChange | undefined {
  const queryClient = useQueryClient();
  const key = roleSetKey(session);
  const [seen, setSeen] = useState<{ key: string; session: Session } | undefined>(undefined);
  const [change, setChange] = useState<RoleChange | undefined>(undefined);
  const roleSetChanged = session !== undefined && key !== undefined && key !== seen?.key;
  if (roleSetChanged) {
    setSeen({ key, session });
    if (seen !== undefined) setChange(describe(seen.session, session));
  }
  const first = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (key === undefined) return;
    if (first.current === undefined) {
      first.current = key;
      return;
    }
    void refreshForRoles(queryClient);
  }, [key, queryClient]);
  return change;
}
