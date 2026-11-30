import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";

import { I18nProvider, type Catalogs, type Locale } from "../i18n";
import type { AppRouter } from "./router";

export interface AppProps {
  router: AppRouter;
  queryClient: QueryClient;
  locale?: Locale;
  /** The merged app catalogs by default. */
  catalogs?: Catalogs;
}

export function App({ router, queryClient, locale = "en", catalogs }: AppProps) {
  return (
    <QueryClientProvider client={queryClient}>
      <I18nProvider locale={locale} {...(catalogs === undefined ? {} : { catalogs })}>
        <RouterProvider router={router} />
      </I18nProvider>
    </QueryClientProvider>
  );
}
