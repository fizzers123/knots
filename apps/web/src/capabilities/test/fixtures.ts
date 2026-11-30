import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";

import { serveMe } from "../../findings/test/helpers";
import { renderApp } from "../../shell/test/render";
import { apiUrl, requestedUrls, server } from "../../shell/test/server";

/**
 * Test helpers of Platform › Capabilities: the contract's demo fixtures (fictional data),
 * changed per test, and the requests the pages made.
 */
type Json = Record<string, unknown>;

function fixture(operation: string): Json {
  return structuredClone(operations[operation]?.response as Json);
}

export const capabilityPage = (change: Json = {}): Json => ({
  ...fixture("getCapability"),
  ...change,
});
export const notebook = (change: Json = {}): Json => ({ ...fixture("getNotebook"), ...change });
export const versionDetail = (change: Json = {}): Json => ({
  ...fixture("getNotebookVersion"),
  ...change,
});
export const gate = (change: Json = {}): Json => ({
  ...fixture("getNotebookPromotionGate"),
  ...change,
});

/** The demo notebook's versions: v3 in PROD, v4 in TEST (both by admin1), v5 a draft. */
export const NOTEBOOK_PATH = "/admin/capabilities/detection/notebooks/bronze-defender-endpoint";

export function json(body: unknown, status = 200) {
  return HttpResponse.json(body as JsonBodyType, { status });
}

/** The version detail of `version`, as the fixture with that number. */
export function serveVersions(meta?: Json): void {
  server.use(
    http.get(
      apiUrl("/capabilities/:capability/notebooks/:stem/versions/:version"),
      ({ params }) => {
        const base = versionDetail();
        const version = { ...(base["version"] as Json) };
        const listed = (notebook()["versions"] as Json[]).find(
          (v) => v["version"] === Number(params["version"]),
        );
        return json({
          ...base,
          version: { ...version, ...(listed ?? {}) },
          ...(meta === undefined ? {} : { meta: { ...(base["meta"] as Json), ...meta } }),
          notebook: {
            ...(base["notebook"] as Json),
            notebookSha256: String((listed ?? version)["notebookSha256"]),
          },
        });
      },
    ),
  );
}

/** `setup` adds handlers after the defaults, so they win. */
export async function openAs(path: string, roles: string[], id = "admin2", setup?: () => void) {
  serveMe(roles, [], id);
  serveVersions();
  setup?.();
  return renderApp(path, { entityDrawer: false });
}

/** The capability and notebook API calls since `since`. */
export function capabilityRequests(since: number): string[] {
  return requestedUrls
    .slice(since)
    .filter((url) => url.includes("/api/v1/capabilities") || url.includes("/api/v1/notebooks"));
}
