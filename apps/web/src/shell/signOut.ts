import { holdLoginRedirect, type Navigator } from "./auth";
import { routePaths } from "./paths";

export const LOGOUT_PATH = "/api/v1/auth/logout";
export const SIGNED_OUT_PATH = routePaths.signedOut;

export type SignedOutResult = "ended" | "sso-open" | "failed" | "login-expired" | "unknown";

/** Only the four known values; anything else promises nothing. */
export function signedOutResult(search: string): SignedOutResult {
  const value = new URLSearchParams(search).get("result");
  return value === "ended" ||
    value === "sso-open" ||
    value === "failed" ||
    value === "login-expired"
    ? value
    : "unknown";
}

/**
 * Where "Sign in again" returns to: the page the refused sign-in was for (`returnTo`,
 * FT-094), only as a same-origin path, else Home.
 */
export function signInReturnTo(search: string): string {
  const value = new URLSearchParams(search).get("returnTo") ?? "/";
  return /^\/(?![/\\])[\x21-\x7e]*$/.test(value) ? value : "/";
}

/** The page to land on: `/signed-out` with a known `result`, never another place. */
export function signedOutHref(result: Exclude<SignedOutResult, "unknown">): string {
  return `${SIGNED_OUT_PATH}?result=${result}`;
}

function urlOnThisPage(target: string): URL | undefined {
  try {
    return new URL(target, window.location.href);
  } catch {
    return undefined;
  }
}

/**
 * The signed-out page that `redirectTo` names, as a same-origin path. The API answered,
 * so the KNOTS session is over: anything unexpected lands on "sso-open", which promises
 * nothing about the IdP session.
 */
export function logoutTarget(body: unknown): string {
  if (typeof body === "object" && body !== null && "redirectTo" in body) {
    const target = (body as { redirectTo: unknown }).redirectTo;
    const url = typeof target === "string" ? urlOnThisPage(target) : undefined;
    if (url !== undefined) {
      const result = signedOutResult(url.search);
      if (
        (url.protocol === "https:" || url.protocol === "http:") &&
        url.pathname === SIGNED_OUT_PATH &&
        (result === "ended" || result === "sso-open")
      ) {
        return signedOutHref(result);
      }
    }
  }
  return signedOutHref("sso-open");
}

/**
 * Sign-out (GP-003). The script POSTs to the API's logout route, which ends the KNOTS
 * session and the identity provider's SSO session on the back channel, and answers
 * `{"redirectTo": "<web>/signed-out?result=..."}`; the page then goes there. The route is
 * outside the OpenAPI contract, so its one field is checked here, and only the web app's
 * own signed-out page with a known `result` is ever followed: never another host, never
 * a token in the URL.
 *
 * Sign out and go to the signed-out page. If the API cannot be reached or refuses (rate
 * limit, cross-site guard), the session may still be active: the page says so and
 * offers to try again ("failed"), instead of pretending the person is signed out.
 *
 * Queries still running on this page get 401 once the session is gone: they must not
 * race the signed-out page with a redirect to the IdP's sign-in, so the login redirect
 * is held first.
 */
export async function signOut(nav: Navigator, fetchFn: typeof fetch = fetch): Promise<void> {
  holdLoginRedirect();
  nav.assign(await logoutTargetOrFailed(fetchFn));
}

async function logoutTargetOrFailed(fetchFn: typeof fetch): Promise<string> {
  const failed = signedOutHref("failed");
  try {
    const response = await fetchFn(LOGOUT_PATH, {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    return response.ok ? logoutTarget(await response.json().catch(() => null)) : failed;
  } catch {
    return failed;
  }
}
