import { test } from "@playwright/test";

export const CHANGES_WORLD = "changes the world";

/**
 * The one shared world of the suite (FT-003). Every spec file sets up what it needs itself
 * (its own steps, `src/` helpers, never another file's tests) and either leaves the shared
 * state as it found it or declares here what it changes for good. A declaration is shown
 * on each of the file's tests in the Playwright report (annotation "changes the world"),
 * so a reader of a run in any order sees what each file left behind.
 *
 *   changesWorld("SEC-INC-48213 resolved", "FINMA initial report submitted");
 *
 * Leave out what a file restores itself (a tag added and removed, a role switched on and
 * off: the role state of every cached session is restored by `src/people.ts`).
 *
 * Declares, for every test of the calling spec file, what it changes for good.
 */
export function changesWorld(...changes: string[]): void {
  test.beforeEach(() => {
    for (const description of changes) {
      test.info().annotations.push({ type: CHANGES_WORLD, description });
    }
  });
}
