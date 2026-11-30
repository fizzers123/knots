import { ApiError } from "./api";
import { routePaths } from "./paths";

export const LOGIN_PATH = "/api/v1/auth/login";
const AUTH_PREFIX = "/api/v1/auth/";
export const STEP_UP_PATH = "/api/v1/auth/step-up";

/** `returnTo` is the in-app path with query and hash; the API accepts only relative paths. */
export function loginUrl(location: Pick<Location, "pathname" | "search" | "hash">): string {
  const returnTo = `${location.pathname}${location.search}${location.hash}`;
  return `${LOGIN_PATH}?returnTo=${encodeURIComponent(returnTo)}`;
}

/** Only `401 unauthenticated`; `mfa_required` and `step_up_required` are handled in place. */
export function isUnauthenticated(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.kind === "http" &&
    error.status === 401 &&
    (error.code === undefined || error.code === "unauthenticated")
  );
}

/** Whether someone is at the page, and when they are back (FT-094). */
export interface Presence {
  /** Visible and used within the last minute (the page load counts as use). */
  here(): boolean;
  /** Calls `then` once, at the next use of the visible page or when it becomes visible. */
  whenBack(then: () => void): void;
}

export interface Navigator {
  location: Pick<Location, "pathname" | "search" | "hash">;
  assign(url: string): void;
  /** Without it the login starts at once (tests, and the sign-out page's own links). */
  presence?: Presence;
}

/** How long after the last use the person still counts as at the page. */
export const PRESENCE_MS = 60_000;
const USE_EVENTS = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;

/**
 * Presence from the page's own events: `now` is a monotonic clock whose zero is the page
 * load (`performance.now`), so a page just opened counts as used.
 */
export function trackPresence(
  win: Pick<Window, "addEventListener" | "removeEventListener">,
  doc: Pick<Document, "visibilityState" | "addEventListener" | "removeEventListener">,
  now: () => number,
): Presence {
  let lastUse = 0;
  const waiting: (() => void)[] = [];
  const visible = () => doc.visibilityState === "visible";
  const back = () => {
    for (const then of waiting.splice(0)) then();
  };
  const used = () => {
    lastUse = now();
    if (visible()) back();
  };
  for (const name of USE_EVENTS) win.addEventListener(name, used, { passive: true });
  win.addEventListener("focus", used);
  doc.addEventListener("visibilitychange", () => {
    if (visible()) used();
  });
  return {
    here: () => visible() && now() - lastUse <= PRESENCE_MS,
    whenBack: (then) => {
      waiting.push(then);
    },
  };
}

let presence: Presence | undefined;

/** The browser's presence, tracked from the first call on (the shell calls it at start). */
export function browserPresence(): Presence {
  presence ??= trackPresence(window, document, () => performance.now());
  return presence;
}

let redirecting = false;

/**
 * Session expiry: any API call answering 401 `unauthenticated` sends the browser to the
 * API's OIDC login, which returns to the current page afterwards (NFR-03).
 *
 * FT-094: only when someone is at the page. A session ends while nobody is there (the idle
 * or absolute timeout; a timer or a poll of the page finds out, in a background tab too),
 * and a login started then sat on the IdP's page past the login timeout, so the person's
 * first sign-in on return was refused. The login now starts when the person is back: the
 * page visible and used within the last minute, or the next use after that.
 *
 * Redirect once per page load, and never from the auth routes themselves, so a broken
 * login cannot loop, nor from the signed-out page, which must not sign the person in
 * again by itself. With a `presence`, the login starts once someone is at the page
 * (FT-094), back to the page they are on then. Returns whether it redirected or will.
 */
export function redirectToLogin(nav: Navigator): boolean {
  const path = nav.location.pathname;
  if (redirecting || path.startsWith(AUTH_PREFIX) || path === routePaths.signedOut) return false;
  redirecting = true;
  const start = () => {
    nav.assign(loginUrl(nav.location));
  };
  if (nav.presence === undefined || nav.presence.here()) start();
  else nav.presence.whenBack(start);
  return true;
}

/**
 * Sign-out has started (GP-003): a query of the page that answers 401 once the session is
 * gone must not send the browser to the IdP's sign-in instead of the signed-out page.
 * The page load that follows sign-out starts afresh.
 */
export function holdLoginRedirect(): void {
  redirecting = true;
}

/** For tests only. */
export function resetLoginRedirect(): void {
  redirecting = false;
}

export function browserNavigator(): Navigator {
  return {
    location: window.location,
    assign: (url) => {
      window.location.assign(url);
    },
    presence: browserPresence(),
  };
}
