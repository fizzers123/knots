import { createMemoryHistory } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import type { Catalogs } from "../../i18n";
import { App } from "../App";
import { createQueryClient } from "../queryClient";
import type { PaletteComponent } from "../palette";
import { createAppRouter } from "../router";

export interface RenderAppOptions {
  /** Feature route modules; the discovered ones by default. */
  featureModules?: Readonly<Record<string, unknown>>;
  catalogs?: Catalogs;
  /** Mount the shell's entity drawer host (default true). */
  entityDrawer?: boolean;
  /** A component in the command palette slot; none by default (`null`). */
  palette?: PaletteComponent | null;
}

/**
 * Renders the full app (shell, providers, router) at a path. Feature tests use it so
 * their routes run inside the real layout:
 *   const { user } = await renderApp("/queues/soc-l2");
 */
export async function renderApp(path = "/", options: RenderAppOptions = {}) {
  const queryClient = createQueryClient({ retry: false });
  const history = createMemoryHistory({ initialEntries: [path] });
  const router = createAppRouter({
    queryClient,
    history,
    ...(options.featureModules === undefined ? {} : { featureModules: options.featureModules }),
    ...(options.entityDrawer === undefined ? {} : { entityDrawer: options.entityDrawer }),
    palette: options.palette ?? null,
  });
  const user = userEvent.setup();
  const result = render(
    <App
      router={router}
      queryClient={queryClient}
      {...(options.catalogs === undefined ? {} : { catalogs: options.catalogs })}
    />,
  );
  await screen.findByRole("main");
  return { ...result, user, router, queryClient };
}
