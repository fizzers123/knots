import {
  discardNotebookDraft,
  getEditorAccess,
  getNotebook,
  listNotebookDrafts,
  openNotebookDraft,
  schemas,
  submitNotebookDraft,
} from "@vibesoar/contracts-ts";
import { afterEach, describe, expect, it } from "vitest";

import { callApi } from "../shell/api";
import { server } from "../shell/test/server";
import { DEV_DRAFT_STATES, handlers, setDevDraftState } from "./devHandlers";

/**
 * The edit page's dev mocks (`vite dev`, ?draft=<state>) answer what the real API could
 * send: every answer passes its generated zod schema, and the page's buttons move the
 * draft through open, submitted, in TEST and discarded.
 */
const STEM = "bronze-defender-endpoint";
const BODY = {
  headCommitSha: "9e1d7b0c2a4f6e8d0c2b4a6f8e0d2c4b6a8f0e2d",
  contentSha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  justification: "Paging of the machine actions, bank change CHG-48410.",
};

const drafts = () =>
  callApi(listNotebookDrafts("detection", STEM), schemas.ListNotebookDraftsResponse);

afterEach(() => setDevDraftState(undefined));

describe("dev mocks of the edit page", () => {
  it.each(DEV_DRAFT_STATES)("serve a valid %s state", async (state) => {
    server.use(...handlers);
    setDevDraftState(state);
    const listed = await drafts();
    expect(listed.length).toBe(state === "none" ? 0 : 1);
    const notebook = await callApi(getNotebook("detection", STEM), schemas.GetNotebookResponse);
    expect(notebook.versions?.some((v) => v.version === 6)).toBe(
      state === "submitted" || state === "passed",
    );
    const editor = await callApi(getEditorAccess(), schemas.GetEditorAccessResponse);
    expect(editor.enabled).toBe(state !== "off");
  });

  it("move from no draft to open, submitted, in TEST, and discard", async () => {
    server.use(...handlers);
    setDevDraftState("none");
    const opened = await callApi(
      openNotebookDraft("detection", STEM),
      schemas.OpenNotebookDraftResponse,
    );
    expect(opened.state).toBe("open");
    const submitted = await callApi(
      submitNotebookDraft("detection", STEM, BODY),
      schemas.SubmitNotebookDraftResponse,
    );
    expect(submitted.state).toBe("submitted");
    const deployed = await callApi(
      submitNotebookDraft("detection", STEM, BODY),
      schemas.SubmitNotebookDraftResponse,
    );
    expect(deployed.state).toBe("in_test");
    expect(await drafts()).toEqual([]);
    setDevDraftState("open");
    const discarded = await callApi(
      discardNotebookDraft("detection", STEM, BODY),
      schemas.DiscardNotebookDraftResponse,
    );
    expect(discarded.state).toBe("discarded");
    expect(await drafts()).toEqual([]);
  });
});
