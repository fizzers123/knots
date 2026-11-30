import { useMatch, useRouterState, type ParsedLocation } from "@tanstack/react-router";
import { useState } from "react";

/**
 * The list's own location (GP-002). The router moves its location as soon as a navigation
 * starts, but keeps the list rendered until the next page is ready. Read naively, the list
 * would then see the work item's URL as its own: it would remember the work item page as
 * "the list" for "back to the list" (shell/browse.ts) and refetch itself with the work item
 * page's (empty) search. This hook gives the router's location while it is on this list's
 * path, and the list's last own location while the router is on its way elsewhere.
 *
 * The last own location is kept by adjusting state while rendering, React's pattern for
 * remembering a previous value. A list never on its own path yet (not expected: the list is
 * its route's page) gets the router's location.
 */
export function useListLocation(): ParsedLocation {
  const ownPath = useMatch({ strict: false, select: (match) => match.pathname });
  const location = useRouterState({ select: (state) => state.location });
  const own = location.pathname === ownPath;
  const [lastOwnLocation, setLastOwnLocation] = useState<ParsedLocation | undefined>(
    own ? location : undefined,
  );
  if (own && location !== lastOwnLocation) setLastOwnLocation(location);
  return own ? location : (lastOwnLocation ?? location);
}
