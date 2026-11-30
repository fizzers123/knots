import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { installFakeActivityApi, makeEntry } from "./test/fakeApi";
import { renderFeed } from "./test/harness";

/**
 * AN-105: on a ticket whose dates are masked for the reader, an entry's `maskedFields` names
 * its times; the feed shows the CID placeholder for when, keeps the "edited" marker without
 * its time, and a cleared entry keeps its time. The UI decides from the list only.
 */
const SUITE = "withheld activity times (AN-105)";

describe(SUITE, () => {
  it("shows the placeholder for a withheld time and the time where it is shown", async () => {
    installFakeActivityApi({
      entries: [
        makeEntry({
          kind: "comment",
          createdAt: null,
          editedAt: null,
          version: 2,
          maskedFields: ["createdAt", "editedAt"],
        }),
        makeEntry({ kind: "system", createdAt: null, maskedFields: ["createdAt"] }),
        makeEntry({
          kind: "comment",
          actorId: "avogel",
          editedAt: "2026-10-27T08:09:00Z",
          version: 2,
          maskedFields: [],
        }),
      ],
    });
    await renderFeed();
    const list = await screen.findByRole("list", { name: /activity/i });
    const [comment, note, cleared] = Array.from(list.children) as HTMLElement[];
    for (const withheld of [comment, note]) {
      expect(withheld?.querySelector("time")).toBeNull();
      expect(withheld?.querySelector("[data-cid-masked]")).not.toBeNull();
    }
    expect(comment?.textContent).toContain("edited");
    expect(comment?.querySelector("[title]")).toBeNull();
    expect(cleared?.querySelector("time")?.getAttribute("dateTime")).toBe("2026-10-27T08:05:00Z");
    expect(cleared?.querySelector("[data-cid-masked]")).toBeNull();
    expect(cleared?.querySelector("[title]")).not.toBeNull();
  });
});
