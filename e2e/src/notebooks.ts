import type { APIResponse, Page } from "@playwright/test";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

export function obj(value: Json | undefined): JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

export function list(value: Json | undefined): Json[] {
  if (Array.isArray(value)) return value;
  const items = obj(value)["items"];
  return Array.isArray(items) ? items : [];
}

export function str(value: Json | undefined): string {
  return typeof value === "string" ? value : "";
}

export function num(value: Json | undefined): number {
  return typeof value === "number" ? value : 0;
}

/**
 * The notebook life cycle (NB-015, ADR 0021 section 6) as the capability pages call it,
 * with a person's own session: reads for the waits, and the writes the specs and
 * operators make where the page offers no control of its own (or as the setup's terminal
 * does: sync, deploy). Every gate is the API's; nothing here waives or stubs one.
 *
 * Reads and writes as one person. A refusal throws with its status and error body.
 */
export interface Client {
  readonly who: string;
  get(path: string): Promise<Json>;
  post(path: string, data: JsonObject): Promise<Json>;
}

export class ApiRefusal extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
    where: string,
  ) {
    super(`${where}: HTTP ${String(status)} ${body.slice(0, 400)}`);
  }
}

async function answer(response: APIResponse, where: string): Promise<Json> {
  if (!response.ok()) throw new ApiRefusal(response.status(), await response.text(), where);
  return (await response.json()) as Json;
}

/** A page's own session against the web app's origin (`/api/v1/...`). */
export function pageClient(page: Page, who: string): Client {
  return {
    who,
    get: async (path) => answer(await page.request.get(`/api/v1${path}`), `GET ${path}`),
    post: async (path, data) =>
      answer(await page.request.post(`/api/v1${path}`, { data }), `POST ${path}`),
  };
}

export interface NotebookRef {
  capability: string;
  stem: string;
}

export const XDR_INTAKE: NotebookRef = { capability: "detection", stem: "bronze-defender-xdr" };
export const XDR_SILVER: NotebookRef = { capability: "detection", stem: "silver-defender-xdr" };
export const ISOLATE_ACT: NotebookRef = {
  capability: "detection",
  stem: "act-defender-endpoint-endpoint-isolate",
};

export function notebookId(ref: NotebookRef): string {
  return `${ref.capability}/${ref.stem}`;
}

/** NB-015's connector chain of a request notebook (Bronze, requests, Act). */
export function storageId(ref: NotebookRef): string {
  return `${ref.capability}--${ref.stem}`;
}

export function notebookBase(ref: NotebookRef): string {
  return `/capabilities/${ref.capability}/notebooks/${ref.stem}`;
}

export function versionBase(ref: NotebookRef, version: number): string {
  return `${notebookBase(ref)}/versions/${String(version)}`;
}

/** The notebook page in the web app, optionally on one version. */
export function notebookPage(ref: NotebookRef, version?: number): string {
  const base = `/admin/capabilities/${ref.capability}/notebooks/${ref.stem}`;
  return version === undefined ? base : `${base}?view=version&version=${String(version)}`;
}

export async function notebook(client: Client, ref: NotebookRef): Promise<JsonObject> {
  return obj(await client.get(notebookBase(ref)));
}

export async function versions(client: Client, ref: NotebookRef): Promise<JsonObject[]> {
  return list(obj(await notebook(client, ref))["versions"]).map(obj);
}

export async function newest(client: Client, ref: NotebookRef): Promise<JsonObject | undefined> {
  const all = await versions(client, ref);
  return all.reduce<JsonObject | undefined>(
    (best, v) => (best === undefined || num(v["version"]) > num(best["version"]) ? v : best),
    undefined,
  );
}

/** The version as its page reads it (with the hashes the gate binds). */
export async function version(client: Client, ref: NotebookRef, n: number): Promise<JsonObject> {
  return obj(obj(await client.get(versionBase(ref, n)))["version"]);
}

export async function statusOf(client: Client, ref: NotebookRef, n: number): Promise<string> {
  return str((await versions(client, ref)).find((v) => num(v["version"]) === n)?.["status"]);
}

export async function prodVersion(client: Client, ref: NotebookRef): Promise<number> {
  return num((await notebook(client, ref))["prodVersion"]);
}

export async function gate(client: Client, ref: NotebookRef, n: number): Promise<JsonObject> {
  return obj(await client.get(`${versionBase(ref, n)}/promotion-gate`));
}

export function checks(found: JsonObject): JsonObject[] {
  return list(found["checks"]).map(obj);
}

export function check(found: JsonObject, name: string): JsonObject {
  return checks(found).find((c) => str(c["name"]) === name) ?? {};
}

/** The checks that do not pass yet, as `name:refusal`. */
export function openChecks(found: JsonObject, ignore: readonly string[] = []): string[] {
  return checks(found)
    .filter((c) => c["passed"] !== true && !ignore.includes(str(c["name"])))
    .map((c) => `${str(c["name"])}:${str(c["refusal"])}`);
}

export async function sync(client: Client): Promise<JsonObject> {
  return obj(await client.post("/notebooks/sync", {}));
}

export async function deploy(
  client: Client,
  ref: NotebookRef,
  n: number,
  justification: string,
  note: string,
): Promise<void> {
  const v = await version(client, ref, n);
  await client.post(`${versionBase(ref, n)}/deploy-test`, {
    commitSha: str(v["commitSha"]),
    notebookSha256: str(v["notebookSha256"]),
    justification,
    note,
  });
}

export async function promote(
  client: Client,
  ref: NotebookRef,
  n: number,
  justification: string,
  note: string,
  extra: JsonObject = {},
): Promise<void> {
  const v = await version(client, ref, n);
  const found = await gate(client, ref, n);
  await client.post(`${versionBase(ref, n)}/promote-prod`, {
    commitSha: str(v["commitSha"]),
    notebookSha256: str(v["notebookSha256"]),
    testSha256: str(v["testSha256"]),
    ...(str(v["requestsSha256"]) === "" ? {} : { requestsSha256: str(v["requestsSha256"]) }),
    reviewedShadowRunIds: list(check(found, "shadow")["shadowRunIds"]).map(str),
    justification,
    restorePrevious: "allowed",
    note,
    ...extra,
  });
}

/** Waits for `probe` to give a value; checks every `everyMs`. */
export async function until<T>(
  what: string,
  timeoutMs: number,
  probe: () => Promise<T | undefined>,
  everyMs = 5000,
): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const found = await probe();
    if (found !== undefined) return found;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((done) => setTimeout(done, everyMs));
  }
}

/** The newest version past its tests (not `draft`), once the worker ran them. */
export async function tested(
  client: Client,
  ref: NotebookRef,
  above: number,
  timeoutMs: number,
): Promise<JsonObject> {
  return until(
    `the tests of ${notebookId(ref)} v${String(above + 1)} or later`,
    timeoutMs,
    async () => {
      const found = await newest(client, ref);
      return found !== undefined &&
        num(found["version"]) > above &&
        str(found["status"]) !== "draft"
        ? found
        : undefined;
    },
  );
}

/** Audit records of one action, newest first (an auditor's or admin's read). */
export async function records(client: Client, action: string): Promise<JsonObject[]> {
  return list(await client.get(`/audit/records?action=${action}&limit=200`)).map(obj);
}

export function payload(record: JsonObject): JsonObject {
  return obj(obj(record["details"])["payload"]);
}

/** The canary round (`notebook.canaries_run`) of one switch of a notebook version. */
export async function notebookRound(
  client: Client,
  ref: NotebookRef,
  n: number,
  which: "promotion" | "rollback",
  timeoutMs: number,
): Promise<JsonObject> {
  return until(`the ${which} round of ${notebookId(ref)} v${String(n)}`, timeoutMs, async () =>
    (await records(client, "notebook.canaries_run"))
      .map(payload)
      .find(
        (p) =>
          str(p["notebookId"]) === notebookId(ref) &&
          num(p["version"]) === n &&
          str(p["switch"]) === which,
      ),
  );
}

/** The read shadow windows of a request notebook version (its connector chain's). */
export async function readShadows(
  client: Client,
  ref: NotebookRef,
  n: number,
): Promise<JsonObject[]> {
  return list(
    await client.get(`/connectors/${storageId(ref)}/versions/${String(n)}/shadow-runs`),
  ).map(obj);
}

export interface ShadowSum {
  ids: string[];
  polls: number;
  same: number;
  other: number;
}

export function sumReads(runs: readonly JsonObject[]): ShadowSum {
  const done = runs.filter((r) => str(r["kind"]) === "read" && str(r["status"]) === "completed");
  const counts = done.map((r) => obj(r["read"]));
  const sum = (key: string) => counts.reduce((total, c) => total + num(c[key]), 0);
  return {
    ids: done.map((r) => str(r["id"])),
    polls: sum("polls"),
    same: sum("same"),
    other: sum("changed") + sum("new") + sum("missing") + sum("errors"),
  };
}

/** The open emergency stop of a connector or source, from the connector definitions. */
export async function openStop(
  client: Client,
  connectorId: string,
): Promise<JsonObject | undefined> {
  const found = list(await client.get("/connectors/definitions"))
    .map(obj)
    .find((d) => str(d["connectorId"]) === connectorId);
  const stopped = obj(found?.["stopped"]);
  return str(stopped["activationId"]) === "" ? undefined : stopped;
}

/**
 * FT-003: a source a spec stopped runs again when the spec ends, also after a failed step,
 * so no later file finds it stopped. `client` is another person than the one who stopped
 * it (K18). Returns whether it was stopped.
 */
export async function resumeSourceIfStopped(
  client: Client,
  capability: string,
  sourceId: string,
  justification: string,
): Promise<boolean> {
  const stop = await openStop(client, sourceId);
  if (stop === undefined) return false;
  await client.post(`/capabilities/${capability}/sources/${sourceId}/resume`, {
    stopActivationId: str(stop["activationId"]),
    justification,
  });
  return true;
}

/** As `resumeSourceIfStopped`, for a connector stopped on its connector page. */
export async function resumeConnectorIfStopped(
  client: Client,
  connectorId: string,
  reason: string,
): Promise<boolean> {
  const stop = await openStop(client, connectorId);
  if (stop === undefined) return false;
  await client.post(`/connectors/${connectorId}/resume`, {
    stopActivationId: str(stop["activationId"]),
    reason,
  });
  return true;
}
