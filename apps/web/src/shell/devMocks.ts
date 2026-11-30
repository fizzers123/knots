import type { HttpHandler } from "msw";

export interface MockEnv {
  DEV: boolean;
  MODE: string;
  VITE_API_MOCKS?: string | undefined;
}

/** Mocks run in `vite dev` unless VITE_API_MOCKS=false (then /api goes to the real API). */
export function shouldStartMocks(env: MockEnv): boolean {
  return env.DEV && env.MODE === "development" && env.VITE_API_MOCKS !== "false";
}

/**
 * A feature may answer some operations with a richer dev state in
 * `src/<feature>/devHandlers.ts` (`export const handlers: readonly HttpHandler[]`). They
 * come first, so they win over the contract fixtures; a handler that returns nothing falls
 * through to the fixture.
 */
const featureHandlers = import.meta.glob<{ handlers?: readonly HttpHandler[] }>(
  "../*/devHandlers.ts",
);

/**
 * Dev only: answers /api/v1 with the contract's demo fixtures through an MSW service
 * worker. main.tsx imports this behind `import.meta.env.DEV`, so production builds
 * contain neither MSW nor the fixtures.
 */
export async function startMocks(): Promise<void> {
  const [{ setupWorker }, { createMockHandlers }, ...features] = await Promise.all([
    import("msw/browser"),
    import("@vibesoar/contracts-ts"),
    ...Object.values(featureHandlers).map((load) => load()),
  ]);
  const extra = features.flatMap((feature) => feature.handlers ?? []);
  await setupWorker(...extra, ...createMockHandlers()).start({
    onUnhandledFrame: "bypass",
    quiet: true,
  });
}
