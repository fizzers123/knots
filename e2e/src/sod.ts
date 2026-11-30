import type { Page, Response } from "@playwright/test";

/**
 * The SoD assessment wait (SM-012): while KNOTS Simple Identity Governance still assesses an
 * access request, its approver's decision answers 409 `sod_assessment_pending` (at most
 * SOD_PENDING_WINDOW, 2 minutes, apps/api/src/vibesoar_api/identity/decisions.py). The
 * inbox shows that only as "could not be decided", so a person tries again a little later.
 * Exactly this reason is retried, with backoff; every other answer is the caller's to check.
 */
export const SOD_PENDING = "sod_assessment_pending";

/** Waits between tries: about 2.5 minutes in all, a little more than the API's window. */
const BACKOFF_MS = [3_000, 5_000, 10_000, 15_000, 20_000, 30_000, 30_000, 40_000];

function isDecision(response: Response): boolean {
  return (
    response.request().method() === "POST" &&
    /\/api\/v1\/(tickets|approvals)\/[^/]+\/decision$/.test(new URL(response.url()).pathname)
  );
}

/** True when the API refused the decision because the SoD assessment is still pending. */
export async function sodPending(response: Response): Promise<boolean> {
  if (response.status() !== 409) return false;
  try {
    const body: unknown = await response.json();
    if (typeof body !== "object" || body === null) return false;
    const details: unknown = (body as Record<string, unknown>)["details"];
    if (typeof details !== "object" || details === null) return false;
    return (details as Record<string, unknown>)["reason"] === SOD_PENDING;
  } catch {
    return false;
  }
}

/**
 * Runs `decide` (fill the note and click Approve or Reject in an inbox card) and waits for
 * the decision's answer. On 409 `sod_assessment_pending` it waits, runs `again` (reload the
 * inbox) and decides once more; any other answer ends the loop, for the caller to assert
 * the UI's confirmation. Returns how many tries were refused as pending.
 */
export async function decideAfterSod(
  page: Page,
  decide: () => Promise<void>,
  again: () => Promise<void> = async () => {
    await page.reload();
  },
): Promise<number> {
  for (let attempt = 0; ; attempt += 1) {
    const answer = page.waitForResponse(isDecision, { timeout: 30_000 });
    await decide();
    const response = await answer;
    if (!(await sodPending(response))) return attempt;
    const wait = BACKOFF_MS[attempt];
    if (wait === undefined) {
      throw new Error("the SoD assessment was still pending after the API's window");
    }
    await page.waitForTimeout(wait);
    await again();
  }
}
