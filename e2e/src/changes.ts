import { readFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { REPO_ROOT } from "./cli";
import { type DemoChange, DEMO_CHANGES, commitDemoChange } from "./content";
import {
  ApiRefusal,
  type Client,
  ISOLATE_ACT,
  type JsonObject,
  type NotebookRef,
  XDR_INTAKE,
  deploy,
  newest,
  num,
  str,
  sync,
  until,
  versions,
} from "./notebooks";

const MINUTE = 60_000;

/** On a fresh reset the change is version 2 (version 1 is the shipped baseline). */
const DEMO_CHANGE_VERSION = 2;

function fromRoot(path: string): string {
  return isAbsolute(path) ? path : resolve(REPO_ROOT, path);
}

export const WORLD_URL = (
  process.env["VIBESOAR_MOCK_WORLD_URL"] ?? "http://127.0.0.1:8010"
).replace(/\/$/, "");
const ADMIN_FILE = fromRoot(
  process.env["VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE"] ?? "secrets/mock-world-admin.json",
);

/** The mock world's admin token (`VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`); never logged. */
export function worldAdminToken(): string {
  const values = JSON.parse(readFileSync(ADMIN_FILE, "utf8")) as Record<string, unknown>;
  const token = values["mock-world/admin-token"];
  if (typeof token !== "string" || token === "") {
    throw new Error("VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE holds no mock world admin token");
  }
  return token;
}

/** PROD's Defender XDR in Graph's own shape (`POST /_world/prod/native`), as for CN-031. */
export async function nativeWorld(): Promise<void> {
  const response = await fetch(`${WORLD_URL}/_world/prod/native`, {
    method: "POST",
    headers: { Authorization: `Bearer ${worldAdminToken()}`, "Content-Type": "application/json" },
    body: JSON.stringify({ products: ["defender-xdr"] }),
  });
  if (response.status !== 200) {
    throw new Error(`the mock world answered HTTP ${String(response.status)} to native`);
  }
}

export interface Staged {
  ref: NotebookRef;
  change: DemoChange;
  version: number;
  status: string;
}

/** One change: commit, push, sync and deploy by admin1 (`author`), unless done. */
export async function stageDemoChange(
  author: Client,
  ref: NotebookRef,
  change: DemoChange,
): Promise<Staged> {
  commitDemoChange(change);
  const before = await newest(author, ref);
  if (num(before?.["version"]) < 2) await sync(author);
  const n = DEMO_CHANGE_VERSION;
  let version: JsonObject = await until(`the tests of ${ref.stem} v2`, 10 * MINUTE, async () => {
    const found = (await versions(author, ref)).find((v) => num(v["version"]) === n);
    return found !== undefined && str(found["status"]) !== "draft" ? found : undefined;
  });
  if (str(version["status"]) === "validated") {
    await deployOnceTested(author, ref, n, change);
    version = (await versions(author, ref)).find((v) => num(v["version"]) === n) ?? version;
  }
  return { ref, change, version: n, status: str(version["status"]) };
}

/**
 * The worker's tests of a request notebook run after the sync: the deploy is refused
 * with test_insufficient until they passed (a failed test is final).
 */
async function deployOnceTested(
  author: Client,
  ref: NotebookRef,
  n: number,
  change: DemoChange,
): Promise<void> {
  await until(
    `the deploy of ${ref.stem} v${String(n)}`,
    15 * MINUTE,
    async () => {
      try {
        await deploy(author, ref, n, change.justification, "NB-071 e2e: the demo change of K16.");
        return true;
      } catch (error) {
        if (error instanceof ApiRefusal && error.body.includes("test_insufficient")) {
          return undefined;
        }
        throw error;
      }
    },
    10_000,
  );
}

/**
 * NB-051's two demo changes as admin1 makes them (the first real changes of ADR 0018 K16,
 * as notebooks since NB-060): PROD's Defender XDR switched to its native shape in the mock
 * world, then per change admin1's commit, the push into the stack's content repository,
 * admin1's sync and, once the worker's tests passed, the deploy to TEST with admin1's
 * justification. The promotions are left to the people who review them (08-connectors,
 * 18-capabilities, connectors.op.ts). Idempotent: a version in TEST or PROD is left as
 * it is; `scripts/demo_capabilities.py --changes` may have made the same commits.
 *
 * Both changes in TEST (or further), PROD's Defender XDR native first so the read shadow
 * of v2 compares like with like. Skips the mock world when both are past TEST already.
 */
export async function stageDemoChanges(author: Client): Promise<{ xdr: Staged; act: Staged }> {
  const xdrNow = await newest(author, XDR_INTAKE);
  const actNow = await newest(author, ISOLATE_ACT);
  const settled = (v: JsonObject | undefined) =>
    num(v?.["version"]) >= 2 && ["in_prod", "degraded", "retired"].includes(str(v?.["status"]));
  if (!(settled(xdrNow) && settled(actNow))) await nativeWorld();
  const xdr = await stageDemoChange(author, XDR_INTAKE, DEMO_CHANGES.bronze);
  const act = await stageDemoChange(author, ISOLATE_ACT, DEMO_CHANGES.act);
  return { xdr, act };
}

/**
 * Synthetic alerts in PROD's Defender XDR (`POST /_world/prod/inject`), one every
 * `spacingMs`: each lands in a PROD poll of its own, so a flow shadow run that compares
 * the next PROD batches gets them even when the world is quiet (FT-003: 06-admin alone
 * on a fresh reset waited 18 minutes in vain). Graph lists them like any alert and the
 * flow rejects them (no severity or time of their own), so they open no work item.
 */
export async function probeDefenderAlerts(count: number, spacingMs: number): Promise<void> {
  const token = worldAdminToken();
  for (let i = 0; i < count; i += 1) {
    const response = await fetch(`${WORLD_URL}/_world/prod/inject`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        events: [
          {
            product: "defender-xdr",
            kind: "alert",
            payload: { title: "KNOTS e2e flow shadow probe (synthetic)" },
          },
        ],
      }),
    });
    if (response.status !== 200) {
      throw new Error(`the mock world answered HTTP ${String(response.status)} to inject`);
    }
    await new Promise((done) => setTimeout(done, spacingMs));
  }
}
