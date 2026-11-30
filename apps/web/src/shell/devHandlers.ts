import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

import { DEMO_PEOPLE, isDemoLogin, serverQueues, type DemoPerson } from "./test/demoWorld";

const KEY = "knots.dev.as";

/** Says whether `?as=` could be kept for the tab; without storage the fixture person answers. */
function remembered(): boolean {
  try {
    const as = new URLSearchParams(window.location.search).get("as");
    if (as === null) return true;
    if (isDemoLogin(as)) window.sessionStorage.setItem(KEY, as);
    else window.sessionStorage.removeItem(KEY);
    return true;
  } catch {
    return false;
  }
}

function person(): DemoPerson | undefined {
  try {
    const login = window.sessionStorage.getItem(KEY);
    return isDemoLogin(login) ? DEMO_PEOPLE[login] : undefined;
  } catch {
    return undefined;
  }
}

remembered();

const me = operations["getMe"]?.response as Record<string, unknown>;

/**
 * Dev only (`vite dev` with MSW): look at the sidebar and the top bar as any person of
 * docs/history/redesign/REDESIGN_BACKLOG.md section 2, without Keycloak. Open the app with `?as=<login>` once
 * (avogel, rkeller, pfrei, msteiner, auditor1, admin1, jmeier); it lasts for the tab.
 * `?as=` with nothing after it goes back to the contract fixture (R. Keller, SOC L2).
 * `GET /me` and `GET /queues` then answer from src/shell/test/demoWorld.ts (the nine
 * seeded teams with their topics). Loaded by `devMocks.ts`; never in production.
 */
export const handlers: readonly HttpHandler[] = [
  http.get("/api/v1/me", () => {
    const who = person();
    if (who === undefined) return undefined;
    const { id, displayName, roles, groupIds } = who;
    return HttpResponse.json({ ...me, user: { id, displayName, roles, groupIds } } as JsonBodyType);
  }),
  http.get("/api/v1/queues", () => {
    const who = person();
    if (who === undefined) return undefined;
    return HttpResponse.json(serverQueues(who.roles, who.groupIds) as JsonBodyType);
  }),
];
