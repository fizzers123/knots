import { MutationCache, QueryCache, QueryClient } from "@tanstack/react-query";

import { ApiError } from "./api";
import { isUnauthenticated } from "./auth";

/** Retry network failures and 5xx twice; a 4xx or an invalid body will not improve. */
export function shouldRetry(failureCount: number, error: unknown): boolean {
  if (error instanceof ApiError && (error.kind === "invalid_response" || error.status < 500)) {
    return false;
  }
  return failureCount < 2;
}

export interface QueryClientOptions {
  retry?: boolean;
  /** Called when any query or mutation answers 401 `unauthenticated` (main.tsx: login). */
  onUnauthenticated?: () => void;
}

export function createQueryClient(options: QueryClientOptions = {}): QueryClient {
  const onError = (error: unknown) => {
    if (options.onUnauthenticated !== undefined && isUnauthenticated(error)) {
      options.onUnauthenticated();
    }
  };
  return new QueryClient({
    queryCache: new QueryCache({ onError }),
    mutationCache: new MutationCache({ onError }),
    defaultOptions: {
      queries: {
        retry: options.retry === false ? false : shouldRetry,
        staleTime: 30_000,
        refetchOnWindowFocus: false,
      },
      mutations: { retry: false },
    },
  });
}
