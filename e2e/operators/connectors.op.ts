import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

import { expect, test } from "@playwright/test";

import { stageDemoChanges } from "../src/changes";
import {
  ApiRefusal,
  type Client,
  ISOLATE_ACT,
  type JsonObject,
  type NotebookRef,
  XDR_INTAKE,
  check,
  gate,
  list,
  notebookId,
  notebookRound,
  num,
  obj,
  openChecks,
  promote,
  readShadows,
  statusOf,
  storageId,
  str,
  sumReads,
  until,
  version as versionOf,
  versionBase,
} from "../src/notebooks";
import { CONNECTORS_REPORT } from "./files";
import { ApiError, Cast } from "./world";

/**
 * The first real connector changes (CN-031, ADR 0018 K16), played by the people who make
 * them. Since NB-060 they are NB-051's notebook versions (ADR 0021):
 * `detection/bronze-defender-xdr` v2 (the Bronze intake of Defender XDR in Graph's own
 * shape) and `detection/act-defender-endpoint-endpoint-isolate` v2 (the Act notebook of
 * `endpoint.isolate`). admin1 has committed both and deployed them to TEST with his
 * justification (`scripts/demo_capabilities.py --changes` or the e2e setup; when neither
 * ran, this operator stages them the same way first: commit, push, sync, deploy). Here:
 *
 *  1. the notebook's tests, generated checks and scenarios of both versions pass;
 *  2. the read shadow of bronze-defender-xdr v2 against PROD shows only `same` (the event
 *     ids are equal): admin2 reviews it and promotes v2 with a justification of their own;
 *  3. the promotion's canary round passes: the Defender XDR flow canaries, read from the
 *     audit trail as auditor1;
 *  4. sbrunner (CISO office) approves the Act v2 as the owner team, bound to its hashes;
 *     admin2 promotes it; its canary round passes, every canary a dry run.
 *
 * Every step is the API call the notebook page makes, with the person's own session, and
 * the report says `via: api`. Repeatable: a version in PROD is not promoted again. The
 * report goes to var/demo-connectors-report.json.
 */
const SHADOW_WAIT_MS = Number(process.env["CONNECTORS_SHADOW_WAIT_MINUTES"] ?? "45") * 60_000;
const PROMOTION_NOTES: Record<string, string> = {
  [notebookId(XDR_INTAKE)]:
    "Reviewed: the read shadow against PROD shows only the same alerts; scenarios and checks pass.",
  [notebookId(ISOLATE_ACT)]:
    "Reviewed: the notebook's test covers every line, the generated checks and scenarios pass, " +
    "the CISO office approved it.",
};
const JUSTIFICATIONS: Record<string, string> = {
  [notebookId(XDR_INTAKE)]:
    "Defender XDR read in Graph's own shape; the read shadow found every PROD alert unchanged, " +
    "so version 2 replaces the annotated read without a gap.",
  [notebookId(ISOLATE_ACT)]:
    "endpoint.isolate looks the machine up by name and refuses an ambiguous name; " +
    "owner approval by the CISO office is on record.",
};

function log(line: string): void {
  process.stdout.write(`${line}\n`);
}

/** The operators' cast as a notebook client: reads and writes with the person's session. */
function as(cast: Cast, login: string): Client {
  const refusal = (error: unknown): never => {
    if (error instanceof ApiError) throw new ApiRefusal(error.status, error.body, error.message);
    throw error;
  };
  return {
    who: login,
    get: async (path) => cast.get(login, path).catch(refusal),
    post: async (path, data) => cast.apiWrite(login, "POST", path, data).catch(refusal),
  };
}

interface Step {
  step: string;
  status: "done" | "skipped";
  via: "api" | "none";
  actor: string | null;
  seconds: number;
  note?: string;
}

const steps: Step[] = [];

async function step(
  name: string,
  actor: string | null,
  run: () => Promise<string | undefined | "skipped">,
): Promise<void> {
  const t0 = Date.now();
  const result = await run();
  const entry: Step = {
    step: name,
    status: result === "skipped" ? "skipped" : "done",
    via: actor === null ? "none" : "api",
    actor,
    seconds: Math.round((Date.now() - t0) / 1000),
    ...(result !== undefined && result !== "skipped" ? { note: result } : {}),
  };
  steps.push(entry);
  log(
    `[connectors] ${name}: ${entry.status} (${String(entry.seconds)} s)${entry.note === undefined ? "" : `, ${entry.note}`}`,
  );
}

/** The latest run per check or scenario, once none is running; their ids and statuses. */
async function scenarioRuns(reader: Client, ref: NotebookRef, n: number): Promise<JsonObject[]> {
  const path = `/connectors/${storageId(ref)}/versions/${String(n)}/scenario-runs`;
  return until(`the checks and scenarios of ${ref.stem} v${String(n)}`, 600_000, async () => {
    const latest = new Map<string, JsonObject>();
    for (const raw of list(await reader.get(path))) {
      const run = obj(raw);
      const key = `${str(run["check"])}:${str(run["scenarioId"])}`;
      const known = latest.get(key);
      if (known === undefined || str(run["startedAt"]) > str(known["startedAt"])) {
        latest.set(key, run);
      }
    }
    const runs = [...latest.values()];
    return runs.length > 0 && runs.every((r) => str(r["status"]) !== "running") ? runs : undefined;
  });
}

async function promoted(
  promoter: Client,
  ref: NotebookRef,
  n: number,
): Promise<string | "skipped"> {
  if ((await statusOf(promoter, ref, n)) === "in_prod") return "skipped";
  const found = await until(`the gate of ${ref.stem} v${String(n)}`, 600_000, async () => {
    const g = await gate(promoter, ref, n);
    return openChecks(g).length === 0 ? g : undefined;
  });
  expect(openChecks(found), `the gate of ${ref.stem} v${String(n)} for admin2`).toEqual([]);
  await promote(
    promoter,
    ref,
    n,
    JUSTIFICATIONS[notebookId(ref)] ?? "",
    PROMOTION_NOTES[notebookId(ref)] ?? "",
  );
  const now = await versionOf(promoter, ref, n);
  expect(str(now["status"])).toBe("in_prod");
  return `v${String(n)} in PROD by ${str(now["promotedBy"])}`;
}

function describeRound(round: JsonObject): string {
  const actions = list(round["actions"]).map(obj);
  if (actions.length > 0) {
    const outcomes = actions.map((a) => `${str(a["actionId"])}=${str(a["outcome"])}`);
    return `${String(actions.length)} dry-run action canaries (${outcomes.join(", ")})`;
  }
  return `${String(list(round["flowRunIds"]).length)} flow canaries`;
}

/** The flow canaries the round started (their runs, once finished): all passed. */
async function flowCanaries(reader: Client, round: JsonObject): Promise<string> {
  const wanted = new Set(list(round["flowRunIds"]).map(str));
  expect(wanted.size, "the round runs the flow canaries of the source").toBeGreaterThan(0);
  const runs = await until("the flow canaries of the round", 600_000, async () => {
    const found = list(await reader.get("/canary/runs?trigger=promotion&limit=200"))
      .map(obj)
      .filter((r) => wanted.has(str(r["id"])));
    return found.length === wanted.size && found.every((r) => str(r["status"]) !== "running")
      ? found
      : undefined;
  });
  const statuses = runs.map((r) => `${str(r["flowId"])}=${str(r["status"])}`);
  expect(
    runs.every((r) => str(r["status"]) === "passed"),
    statuses.join(", "),
  ).toBe(true);
  return statuses.join(", ");
}

test("demo-connectors", async ({ browser }) => {
  test.setTimeout(120 * 60_000);
  const started = Date.now();
  const cast = new Cast(browser);
  cast.story = "the connector changes of K16";
  const admin1 = as(cast, "admin1");
  const admin2 = as(cast, "admin2");
  const auditor = as(cast, "auditor1");
  const owner = as(cast, "sbrunner");
  try {
    let xdr = 0;
    let act = 0;
    await step(
      "both versions 2 in TEST (commit, push, sync, deploy as admin1)",
      "admin1",
      async () => {
        const staged = await stageDemoChanges(admin1);
        xdr = staged.xdr.version;
        act = staged.act.version;
        return `${XDR_INTAKE.stem} v${String(xdr)} ${staged.xdr.status}, ${ISOLATE_ACT.stem} v${String(act)} ${staged.act.status}`;
      },
    );

    for (const [ref, n] of [
      [XDR_INTAKE, xdr],
      [ISOLATE_ACT, act],
    ] as const) {
      await step(`${ref.stem} v${String(n)}: checks and scenarios in TEST`, null, async () => {
        if ((await statusOf(admin1, ref, n)) === "in_prod") return "skipped";
        const runs = await scenarioRuns(admin1, ref, n);
        const failed = runs.filter((r) => str(r["status"]) !== "passed");
        expect(
          failed.map((r) => `${str(r["check"])}:${str(r["scenarioId"])}=${str(r["status"])}`),
          `${ref.stem}: every check and scenario passes`,
        ).toEqual([]);
        const names = runs.map((r) => str(r["scenarioId"]) || str(r["check"]));
        return `${String(runs.length)} passed: ${names.join(", ")}`;
      });
    }

    await step(
      "bronze-defender-xdr v2: the read shadow against PROD shows only same",
      "admin2",
      async () => {
        if ((await statusOf(admin2, XDR_INTAKE, xdr)) === "in_prod") return "skipped";
        const shadow = await until(
          "a read shadow with the same alerts",
          SHADOW_WAIT_MS,
          async () => {
            const found = sumReads(await readShadows(admin2, XDR_INTAKE, xdr));
            return found.polls >= 3 && found.same > 0 ? found : undefined;
          },
        );
        expect(shadow.other, "changed, new, missing and errors").toBe(0);
        const reviewed = check(await gate(admin2, XDR_INTAKE, xdr), "shadow");
        return `${String(shadow.ids.length)} window(s), ${String(shadow.polls)} polls, same ${String(shadow.same)}, nothing else; the gate counts ${String(num(reviewed["shadowReviewed"]))}`;
      },
    );
    await step("admin2 promotes bronze-defender-xdr v2", "admin2", () =>
      promoted(admin2, XDR_INTAKE, xdr),
    );
    let xdrRound: JsonObject = {};
    await step("the canary round of bronze-defender-xdr v2 passes", "auditor1", async () => {
      xdrRound = await notebookRound(auditor, XDR_INTAKE, xdr, "promotion", 600_000);
      expect(str(xdrRound["status"]), "the canary round of bronze-defender-xdr").toBe("passed");
      return describeRound(xdrRound);
    });
    await step("the Defender XDR flow canaries pass on v2", "admin2", () =>
      flowCanaries(admin2, xdrRound),
    );

    await step("sbrunner approves endpoint.isolate v2 as the owner team", "sbrunner", async () => {
      if ((await statusOf(admin2, ISOLATE_ACT, act)) === "in_prod") return "skipped";
      if (check(await gate(admin2, ISOLATE_ACT, act), "owner_approval")["passed"] === true) {
        return "skipped";
      }
      const version = await versionOf(owner, ISOLATE_ACT, act);
      await owner.post(`${versionBase(ISOLATE_ACT, act)}/approve-owner`, {
        notebookSha256: str(version["notebookSha256"]),
        ...(str(version["requestsSha256"]) === ""
          ? {}
          : { requestsSha256: str(version["requestsSha256"]) }),
        ...(str(version["codeSha256"]) === "" ? {} : { codeSha256: str(version["codeSha256"]) }),
        justification:
          "CISO office: the notebook isolates only a machine its name finds exactly once; " +
          "an ambiguous name is refused before any write.",
        note: "Owner review of the demo change (operator).",
      });
      const passed = check(await gate(admin2, ISOLATE_ACT, act), "owner_approval");
      expect(passed["passed"], "the owner approval counts in the gate").toBe(true);
      return `approved by sbrunner (${str(passed["approvalId"]).slice(0, 8)})`;
    });
    await step("admin2 promotes endpoint.isolate v2", "admin2", () =>
      promoted(admin2, ISOLATE_ACT, act),
    );
    await step(
      "the canary round of endpoint.isolate v2 passes, dry runs only",
      "auditor1",
      async () => {
        const round = await notebookRound(auditor, ISOLATE_ACT, act, "promotion", 600_000);
        expect(str(round["status"]), "the canary round of endpoint.isolate").toBe("passed");
        expect(round["dryRunOnly"]).toBe(true);
        return describeRound(round);
      },
    );
    await step("both versions 2 stay in PROD", null, async () => {
      for (const [ref, n] of [
        [XDR_INTAKE, xdr],
        [ISOLATE_ACT, act],
      ] as const) {
        expect(`${ref.stem} ${await statusOf(admin1, ref, n)}`).toBe(`${ref.stem} in_prod`);
      }
      return undefined;
    });
  } finally {
    mkdirSync(dirname(CONNECTORS_REPORT), { recursive: true });
    writeFileSync(
      CONNECTORS_REPORT,
      `${JSON.stringify({ durationSeconds: Math.round((Date.now() - started) / 1000), steps }, null, 2)}\n`,
    );
    await cast.close();
  }
});
