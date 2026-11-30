import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  discardNotebookDraft,
  getEditorAccess,
  listNotebookDrafts,
  openNotebookDraft,
  schemas,
  submitNotebookDraft,
  type NotebookDraftDiscard,
  type NotebookDraftSubmit,
} from "@vibesoar/contracts-ts";

import { ApiError } from "../shell/api";
import { call, capabilitiesQueryKey, checked } from "./api";
import type { CapabilityName, NotebookAddress } from "./paths";

/**
 * The draft workspaces of the notebook editor (NB-074, ADR 0022 E2 and E3): list, open,
 * submit (two calls: the first registers the draft's versions and queues their tests, the
 * second deploys this notebook's version to TEST) and discard. Every response is validated
 * with its zod schema and every body before it is sent (NFR-11). The editor's folder
 * becomes a frame URL only after each part of it was checked against the draft it belongs
 * to (GP-013). Whether the editor runs at all comes from the API (`getEditorAccess`,
 * FT-001), never from probing `/editor/`.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type NotebookDraft = Parsed<typeof schemas.ListNotebookDraftsResponseItem>;
export type AssistantStatus = NonNullable<NotebookDraft["assistant"]>;

/**
 * Where the editor container mounts the drafts volume (`editor-drafts`, NB-073
 * `KNOTS_EDITOR_WORKSPACE`). `NotebookDraft.workspace` is relative to it.
 */
export const EDITOR_DRAFTS_ROOT = "/home/knots/drafts";

/** The editor behind the KNOTS session (nginx `location /editor/`, NB-073). */
export const EDITOR_PATH = "/editor/";

/** While a submitted draft's tests run, the page asks again this often. */
export const SUBMITTED_REFRESH_MS = 10_000;

const DAY_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

/**
 * The editor URL of `draft`, or `undefined` when its folder is not exactly
 * `<user>/<capability>-<day>/capabilities/<capability>` of that same draft. Only the
 * caller's own open draft carries a folder (the API leaves it out otherwise).
 */
export function editorUrl(draft: NotebookDraft): string | undefined {
  if (draft.state !== "open" || draft.workspace == null) return undefined;
  const parts = draft.workspace.split("/");
  const [user, name, folder, capability, ...rest] = parts;
  const prefix = `${draft.capability}-`;
  if (
    rest.length > 0 ||
    user !== draft.userId ||
    folder !== "capabilities" ||
    capability !== draft.capability ||
    name === undefined ||
    !name.startsWith(prefix) ||
    !DAY_RE.test(name.slice(prefix.length))
  ) {
    return undefined;
  }
  const query = new URLSearchParams({ folder: `${EDITOR_DRAFTS_ROOT}/${draft.workspace}` });
  return `${EDITOR_PATH}?${query.toString()}`;
}

/** The caller's own draft among the capability's (one per person and capability). */
export function ownDraft(
  drafts: readonly NotebookDraft[],
  userId: string,
): NotebookDraft | undefined {
  return drafts.find(
    (draft) => draft.userId === userId && (draft.state === "open" || draft.state === "submitted"),
  );
}

/** The version a submitted draft registered for this notebook, if it changed it. */
export function versionOfNotebook(draft: NotebookDraft, address: NotebookAddress) {
  const id = `${address.capability}/${address.stem}`;
  return (draft.versions ?? []).find((ref) => ref.notebookId === id);
}

export function draftsQueryOptions(capability: CapabilityName, stem: string) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "drafts", capability, stem] as const,
    queryFn: ({ signal }) =>
      call(listNotebookDrafts(capability, stem, { signal }), schemas.ListNotebookDraftsResponse),
  });
}

/**
 * Whether this installation runs the editor (`KNOTS_EDITOR`, `docs/homelab.md` section 7).
 * The API answers it from its settings with the editor's own guard route (platform
 * admins), so the page never frames an `/editor/` that has nothing behind it (FT-001).
 */
export const editorStatusQueryOptions = queryOptions({
  queryKey: ["notebook-editor", "status"] as const,
  queryFn: ({ signal }) => call(getEditorAccess({ signal }), schemas.GetEditorAccessResponse),
  staleTime: 60_000,
});

/** The editor's state for the page: on, off, or not known yet (loading or failed). */
export type EditorState = "on" | "off" | "pending" | "error";

export function editorState(query: {
  isPending: boolean;
  isError: boolean;
  data?: { enabled?: boolean } | undefined;
}): EditorState {
  if (query.data !== undefined) return query.data.enabled === true ? "on" : "off";
  if (query.isError) return "error";
  return "pending";
}

function useInvalidate() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: capabilitiesQueryKey });
}

export function useOpenDraft() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, stem }: NotebookAddress) =>
      call(openNotebookDraft(capability, stem), schemas.OpenNotebookDraftResponse),
    onSuccess: invalidate,
  });
}

export function useSubmitDraft() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, stem, body }: NotebookAddress & { body: NotebookDraftSubmit }) =>
      call(
        submitNotebookDraft(capability, stem, checked(schemas.SubmitNotebookDraftBody, body)),
        schemas.SubmitNotebookDraftResponse,
      ),
    onSettled: invalidate,
  });
}

export function useDiscardDraft() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, stem, body }: NotebookAddress & { body: NotebookDraftDiscard }) =>
      call(
        discardNotebookDraft(capability, stem, checked(schemas.DiscardNotebookDraftBody, body)),
        schemas.DiscardNotebookDraftResponse,
      ),
    onSettled: invalidate,
  });
}

/** `409 stale_draft`: the person saved in the editor since the page read the draft. */
export function isStale(error: unknown): boolean {
  return error instanceof ApiError && error.reason === "stale_draft";
}
