import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { http, HttpResponse } from "msw";

import { apiUrl, server } from "../../../shell/test/server";
import { SHA, version } from "../../test/fixtures";

/**
 * The matrix editor's test data (CF-031): the demo documents of config/rbac/ as version 3
 * of the CF-030 fixtures, and MSW handlers for the proposal route. Synthetic ids, commits
 * and hashes only.
 */
const RBAC = resolve(import.meta.dirname, "../../../../../../config/rbac");
export const DOCS = Object.fromEntries(
  ["roles", "approvals", "activation", "attributes"].map((name) => [
    name,
    readFileSync(resolve(RBAC, `${name}.yaml`), "utf8"),
  ]),
) as Record<"roles" | "approvals" | "activation" | "attributes", string>;

export const NEW_COMMIT = "9f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6";
const PROPOSAL_ID = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e49";
const AT = "2026-11-10T09:00:00Z";
const COMPILED = "a".repeat(64);

/** The contract trims the text. */
function asTheApiSendsIt(text: string): string {
  return text.trim();
}

export function baseDetail(): Record<string, unknown> {
  return {
    version: version(3, { status: "validated" }),
    documents: Object.entries(DOCS).map(([name, text]) => ({
      path: `config/rbac/${name}.yaml`,
      sha256: "b".repeat(64),
      text: asTheApiSendsIt(text),
    })),
    compiled: { schemaVersion: 1 },
    checks: [],
  };
}

const PASSED = ["schema", "compile", "guardrails", "access_suite"].map((kind) => ({
  kind,
  passed: true,
  ...(kind === "schema" ? {} : { compiledSha256: COMPILED }),
  checkedAt: AT,
}));

export function committed(): Record<string, unknown> {
  const ref = { domain: "rbac", version: 4, commitSha: NEW_COMMIT, status: "validated" };
  return {
    id: PROPOSAL_ID,
    domain: "rbac",
    outcome: "committed",
    baseCommitSha: SHA.v3,
    commitSha: NEW_COMMIT,
    checks: PASSED,
    sync: { domain: "rbac", syncedAt: AT, headCommitSha: NEW_COMMIT, registered: [ref] },
    version: ref,
    proposedAt: AT,
  };
}

export function refused(path: string, reason: string, guardrail: string): Record<string, unknown> {
  return {
    id: PROPOSAL_ID,
    domain: "rbac",
    outcome: "refused",
    baseCommitSha: SHA.v3,
    checks: [
      { kind: "schema", passed: true, checkedAt: AT },
      {
        kind: "compile",
        passed: false,
        failures: [{ path, reason, guardrail }],
        failureCount: 1,
        checkedAt: AT,
      },
    ],
    proposedAt: AT,
  };
}

export interface Recorded {
  bodies: unknown[];
}

/** Answers the proposal with `answer` (a body, or an HTTP error) and records each body. */
export function serveProposal(
  answer: Record<string, unknown> | { status: number; reason?: string },
): Recorded {
  const recorded: Recorded = { bodies: [] };
  server.use(
    http.get(apiUrl("/config/:domain/versions/:version"), () => HttpResponse.json(baseDetail())),
    http.post(apiUrl("/config/:domain/proposals"), async ({ request }) => {
      recorded.bodies.push(await request.json());
      if ("status" in answer && typeof answer.status === "number") {
        const code = answer.status === 404 ? "not_found" : "conflict";
        return HttpResponse.json(
          {
            code,
            message: "x",
            ...(answer.reason === undefined ? {} : { details: { reason: answer.reason } }),
          },
          { status: answer.status },
        );
      }
      return HttpResponse.json(answer);
    }),
  );
  return recorded;
}
