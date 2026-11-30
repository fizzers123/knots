/**
 * Where the stack under test runs. Defaults match `make docker-up` (web on :4173, API on
 * :8000). For `make dev` set E2E_WEB_URL=http://127.0.0.1:5173.
 */
export const WEB_URL = process.env["E2E_WEB_URL"] ?? "http://127.0.0.1:4173";
export const API_URL = process.env["E2E_API_URL"] ?? "http://127.0.0.1:8000";
/** Keycloak of the stack (the isolated stack: :18080). */
export const KEYCLOAK_URL = process.env["E2E_KEYCLOAK_URL"] ?? "http://127.0.0.1:8080";

/** Login entry point of the API; it redirects to Keycloak and back to the web app. */
export function loginUrl(returnTo: string): string {
  return `${API_URL}/api/v1/auth/login?returnTo=${encodeURIComponent(returnTo)}`;
}

/** Context options of every person's browser window (the config's `use` covers `page`). */
export const CONTEXT_OPTIONS = {
  baseURL: WEB_URL,
  locale: "en-US",
  timezoneId: "Europe/Zurich",
  viewport: { width: 1440, height: 1000 },
} as const;
