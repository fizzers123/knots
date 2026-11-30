import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

type Json = Record<string, unknown>;

/**
 * Dev only (`vite dev` with MSW, VITE_API_MOCKS): the edit page's states (NB-076) for the
 * demo notebook `detection/bronze-defender-endpoint`, loaded by `src/shell/devMocks.ts`
 * before the contract fixtures. Open the app with `?as=admin1&draft=<state>` once; it lasts
 * for the tab, and the page's own buttons move between the states:
 *
 * - `none`: admin1 has no draft yet; `Open a draft` opens one;
 * - `open`: the draft in the editor, the assistant switch off (`switched_off`);
 * - `on`: the same with the switch on, sign-in limited to the bank's organisation;
 * - `airgap`: the switch off because there is no egress (`no_egress`);
 * - `off`: the open draft on an installation without the editor (`KNOTS_EDITOR=off`,
 *   FT-001): the page says so in place of the frame;
 * - `submitted`: submitted, version 6 registered and its tests running;
 * - `passed`: submitted, version 6 validated, ready to deploy to TEST.
 *
 * `?draft=` with nothing after it falls back to the contract fixtures. Never in a
 * production build. Everything is fictional: made-up commits and hashes, demo people.
 */
export const DEV_DRAFT_STATES = [
  "none",
  "open",
  "on",
  "airgap",
  "off",
  "submitted",
  "passed",
] as const;
export type DevDraftState = (typeof DEV_DRAFT_STATES)[number];

const KEY = "knots.dev.draft";
const NOTEBOOK = "/api/v1/capabilities/detection/notebooks/bronze-defender-endpoint";
const EDITOR_ACCESS = "/api/v1/editor/access";
const HEAD = "9e1d7b0c2a4f6e8d0c2b4a6f8e0d2c4b6a8f0e2d";
const SUBMIT_COMMIT = "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a";
const CONTENT = "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a";

function isState(value: string | null): value is DevDraftState {
  return value !== null && (DEV_DRAFT_STATES as readonly string[]).includes(value);
}

let memory: DevDraftState | undefined;

/**
 * Writes to the tab's session storage, and says whether it could. Without storage, the
 * `?draft=` state is not remembered and the contract fixtures answer; a move is then kept
 * in memory for this page.
 */
function writtenToSession(write: (storage: Storage) => void): boolean {
  try {
    write(window.sessionStorage);
    return true;
  } catch {
    return false;
  }
}

function remember(): void {
  const wanted = new URLSearchParams(window.location.search).get("draft");
  if (wanted === null) return;
  writtenToSession((storage) => {
    if (isState(wanted)) storage.setItem(KEY, wanted);
    else storage.removeItem(KEY);
  });
}

function current(): DevDraftState | undefined {
  if (memory !== undefined) return memory;
  try {
    const stored = window.sessionStorage.getItem(KEY);
    return isState(stored) ? stored : undefined;
  } catch {
    return undefined;
  }
}

function move(next: DevDraftState): void {
  memory = next;
  writtenToSession((storage) => storage.setItem(KEY, next));
}

/** For the tests: start in `state` (or the contract fixtures with `undefined`). */
export function setDevDraftState(state: DevDraftState | undefined): void {
  memory = state;
}

remember();

function assistant(state: DevDraftState): Json {
  if (state === "on") return { enabled: true, offReason: null, organisationRestricted: true };
  return {
    enabled: false,
    offReason: state === "airgap" ? "no_egress" : "switched_off",
    organisationRestricted: false,
  };
}

export function devDraft(state: DevDraftState): Json | undefined {
  if (state === "none") return undefined;
  const submitted = state === "submitted" || state === "passed";
  return {
    branch: "draft/admin1/detection-2026-11-07",
    userId: "admin1",
    capability: "detection",
    openedOn: "2026-11-07",
    state: submitted ? "submitted" : "open",
    headCommitSha: submitted ? SUBMIT_COMMIT : HEAD,
    contentSha256: CONTENT,
    changedPaths: [
      "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
      "capabilities/detection/tests/test_bronze_defender_endpoint.py",
    ],
    workspace: submitted ? null : "admin1/detection-2026-11-07/capabilities/detection",
    versions: submitted
      ? [{ notebookId: "detection/bronze-defender-endpoint", version: 6, commitSha: SUBMIT_COMMIT }]
      : [],
    assistedBy: submitted ? ["claude"] : [],
    assistant: assistant(state),
  };
}

/** The demo notebook with the submit's version 6, running its tests or validated. */
function notebookWithV6(state: DevDraftState): Json {
  const base = structuredClone(operations["getNotebook"]?.response as Json);
  const versions = base["versions"] as Json[];
  const first = versions[0] ?? {};
  return {
    ...base,
    versions: [
      ...versions,
      {
        ...first,
        version: 6,
        commitSha: SUBMIT_COMMIT,
        author: "admin1",
        committedAt: "2026-11-07T14:31:00Z",
        status: state === "passed" ? "validated" : "draft",
        environment: "none",
        justification: null,
        deployedBy: null,
        deployedAt: null,
        promotedBy: null,
        promotedAt: null,
        testReport: null,
        assistedBy: ["claude"],
      },
    ],
  };
}

const answer = (body: Json | Json[]) => HttpResponse.json(body as JsonBodyType);

export const handlers: readonly HttpHandler[] = [
  http.get(EDITOR_ACCESS, () => {
    if (current() !== "off") return undefined;
    return answer({ allowed: true, enabled: false });
  }),
  http.get(`${NOTEBOOK}/drafts`, () => {
    const state = current();
    if (state === undefined) return undefined;
    const draft = devDraft(state);
    return answer(draft === undefined ? [] : [draft]);
  }),
  http.get(NOTEBOOK, () => {
    const state = current();
    if (state !== "submitted" && state !== "passed") return undefined;
    return answer(notebookWithV6(state));
  }),
  http.post(`${NOTEBOOK}/draft`, () => {
    const state = current();
    if (state === undefined) return undefined;
    if (state === "none") move("open");
    const draft = devDraft(current() ?? "open");
    return answer(draft ?? {});
  }),
  http.post(`${NOTEBOOK}/draft/submit`, () => {
    const state = current();
    if (state === undefined) return undefined;
    if (state === "submitted" || state === "passed") {
      const draft = devDraft(state) ?? {};
      move("none");
      return answer({ ...draft, state: "in_test" });
    }
    move("submitted");
    return answer(devDraft("submitted") ?? {});
  }),
  http.post(`${NOTEBOOK}/draft/discard`, () => {
    const state = current();
    if (state === undefined) return undefined;
    const draft = devDraft(state) ?? {};
    move("none");
    return answer({ ...draft, state: "discarded" });
  }),
];
