import "./styles/base.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./shell/App";
import { browserNavigator, redirectToLogin } from "./shell/auth";
import { createQueryClient } from "./shell/queryClient";
import { createAppRouter } from "./shell/router";
import { applyTheme, readStoredTheme } from "./shell/theme";

/** Removed from production builds: import.meta.env.DEV is statically false there. */
async function startMocksInDevelopment(): Promise<void> {
  if (import.meta.env.DEV) {
    const { shouldStartMocks, startMocks } = await import("./shell/devMocks");
    if (shouldStartMocks(import.meta.env)) await startMocks();
  }
}

/** An expired session sends the browser to the OIDC login and back (not with mocks). */
function onUnauthenticated(): void {
  redirectToLogin(browserNavigator());
}

async function bootstrap(): Promise<void> {
  const root = document.getElementById("root");
  if (root === null) {
    throw new Error("Missing #root element");
  }
  await startMocksInDevelopment();
  applyTheme(readStoredTheme());
  const queryClient = createQueryClient({ onUnauthenticated });
  const router = createAppRouter({ queryClient });
  createRoot(root).render(
    <StrictMode>
      <App router={router} queryClient={queryClient} />
    </StrictMode>,
  );
}

void bootstrap();
