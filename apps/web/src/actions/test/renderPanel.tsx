import { QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { I18nProvider, type Catalogs } from "../../i18n";
import { createQueryClient } from "../../shell/queryClient";
import { ActionPanel, type ActionPanelProps } from "../ActionPanel";

/** Renders the action panel alone, with the providers the app gives it. */
export function renderPanel(
  props: Partial<ActionPanelProps> = {},
  options: { catalogs?: Catalogs } = {},
) {
  const queryClient = createQueryClient({ retry: false });
  const user = userEvent.setup();
  const result = render(
    <QueryClientProvider client={queryClient}>
      <I18nProvider {...(options.catalogs === undefined ? {} : { catalogs: options.catalogs })}>
        <main>
          <h1>SEC-INC-48213</h1>
          <ActionPanel ticketId="SEC-INC-48213" {...props} />
        </main>
      </I18nProvider>
    </QueryClientProvider>,
  );
  return { ...result, user, queryClient };
}
