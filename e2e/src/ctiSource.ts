import type { Client, Json, JsonObject } from "./notebooks";
import { list, obj, str } from "./notebooks";

/**
 * The demo's CTI source (AN-090, ADR 0030 CT1 and CT6): the optional definitions `taxii-cti`
 * (the reading account) and `taxii-cti-publish` (the push collection's own writer) in PROD,
 * as a fixture of 24-cti and a step of demo-play.
 */
export const CTI_DEFINITIONS = ["taxii-cti", "taxii-cti-publish"] as const;
export type CtiDefinition = (typeof CTI_DEFINITIONS)[number];

export const CTI_OWNER_NOTE =
  "CISO office (owner team): taxii-cti-publish posts one sighting a run to the push " +
  "collection, with its own writer, after a second person approved it.";
export const CTI_PROMOTION =
  "Demo (AN-090): reviewed the version's tests, checks, scenarios and the owner approval as " +
  "the gate shows them; the demo's CTI source.";

const IN_PROD = ["in_prod", "degraded"];

function versionPath(id: CtiDefinition, n: number): string {
  return `/connectors/${id}/versions/${String(n)}`;
}

/** The newest version of a definition, or undefined before the reset's sync. */
export async function newestDefinition(
  client: Client,
  id: CtiDefinition,
): Promise<JsonObject | undefined> {
  const items = list(obj(await client.get(`/connectors/${id}/versions?limit=10`))["items"]);
  const first = items[0];
  return first === undefined ? undefined : obj(first);
}

/** The open checks of a version's gate (`name:refusal`), as `promoter` sees it. */
export function openChecks(gate: JsonObject): string[] {
  return list(gate["checks"])
    .map(obj)
    .filter((c) => c["passed"] !== true && c["waived"] !== true)
    .map((c) => `${str(c["name"])}:${str(c["refusal"])}`);
}

function hashes(version: JsonObject): JsonObject {
  return {
    contentSha256: str(version["contentSha256"]),
    compiledSha256: str(version["compiledSha256"]),
    scriptHashes: list(version["scriptHashes"]) as Json[],
  };
}

export interface CtiReleased {
  id: CtiDefinition;
  version: number;
  done: string;
}

/**
 * One definition in PROD: the owner approval by `owner` where the gate asks for it, the
 * promotion by `promoter`. Throws naming the gate's open checks when it still refuses.
 */
export async function releaseCtiDefinition(
  id: CtiDefinition,
  owner: Client,
  promoter: Client,
): Promise<CtiReleased> {
  const version = await newestDefinition(promoter, id);
  if (version === undefined) {
    throw new Error(`${id}: no version; run scripts/demo_connectors.py --optional first`);
  }
  const n = Number(version["version"]);
  const status = str(version["status"]);
  if (IN_PROD.includes(status)) return { id, version: n, done: `v${String(n)} ${status} already` };
  if (status !== "in_test") throw new Error(`${id} v${String(n)} is ${status}, not in TEST`);
  let gate = obj(await promoter.get(`${versionPath(id, n)}/promotion-gate`));
  let approved = "";
  if (openChecks(gate).some((c) => c.startsWith("owner_approval:"))) {
    await owner.post(`${versionPath(id, n)}/approve-owner`, {
      ...hashes(version),
      note: CTI_OWNER_NOTE,
    });
    approved = `, approved by ${owner.who}`;
    gate = obj(await promoter.get(`${versionPath(id, n)}/promotion-gate`));
  }
  const open = openChecks(gate);
  if (open.length > 0)
    throw new Error(`${id} v${String(n)}: the gate refuses (${open.join(", ")})`);
  await promoter.post(`${versionPath(id, n)}/promote-prod`, {
    commitSha: str(version["commitSha"]),
    ...hashes(version),
    reviewedShadowRunIds: [],
    justification: CTI_PROMOTION,
    restorePrevious: "allowed",
    note: "The demo's CTI source (AN-090).",
  });
  return { id, version: n, done: `v${String(n)} promoted by ${promoter.who}${approved}` };
}

/**
 * Both definitions in PROD (`taxii-cti` first: the writer's read-back uses it).
 *
 * The reset's `finish` (`scripts/demo_connectors.py --optional`) commits both folders as
 * admin1, syncs, deploys each version 1 to TEST with its justification and promotes what the
 * gate allows as admin2: `taxii-cti`, a read-only definition. The writer's
 * `cti.publish_objects` is an action, so its gate asks for the owner team's approval, and
 * team membership comes from the IdP only (KNOTS keeps the groups of a person's last
 * sign-in): here S. Brunner (CISO office), signed in, approves it bound to its hashes, then
 * admin2 promotes it. Nothing is waived; a version in PROD is reported done.
 */
export async function ensureCtiSourceInProd(
  owner: Client,
  promoter: Client,
): Promise<CtiReleased[]> {
  const done: CtiReleased[] = [];
  for (const id of CTI_DEFINITIONS) done.push(await releaseCtiDefinition(id, owner, promoter));
  return done;
}
