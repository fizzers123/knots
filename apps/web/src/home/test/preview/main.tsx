import "../../../styles/base.css";

import { createMemoryHistory } from "@tanstack/react-router";
import { createMockHandlers } from "@vibesoar/contracts-ts";
import { setupWorker } from "msw/browser";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "../../../shell/App";
import { createQueryClient } from "../../../shell/queryClient";
import { createAppRouter } from "../../../shell/router";
import { applyTheme, isThemePreference } from "../../../shell/theme";
import { DEMO_USERS, PERSONAS, worldHandlers, type DemoUser } from "../world";

/**
 * Vite dev entry of the Home preview (RD-012): the whole app at "/" as one demo user, with
 * that person's world answered by MSW (../world.ts) and the contract fixtures for the rest.
 *   /src/home/test/preview/index.html?user=rkeller&theme=dark
 * Not a route and not in the build; the RD-012 screenshots in var/screens/RD-012/ come from it.
 */
const search = new URLSearchParams(window.location.search);
const theme = search.get("theme");
const asked = search.get("user") ?? "rkeller";
const user: DemoUser = DEMO_USERS.find((id) => id === asked) ?? "rkeller";

async function start(): Promise<void> {
  await setupWorker(...worldHandlers(PERSONAS[user], Date.now()), ...createMockHandlers()).start({
    onUnhandledFrame: "bypass",
    quiet: true,
  });
  applyTheme(isThemePreference(theme) ? theme : "system");
  const queryClient = createQueryClient({ retry: false });
  const router = createAppRouter({
    queryClient,
    history: createMemoryHistory({ initialEntries: [search.get("path") ?? "/"] }),
  });
  const root = document.getElementById("root");
  if (root === null) return;
  createRoot(root).render(
    <StrictMode>
      <App router={router} queryClient={queryClient} />
    </StrictMode>,
  );
}

void start();
