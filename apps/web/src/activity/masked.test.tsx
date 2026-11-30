import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { installFakeActivityApi, makeEntry } from "./test/fakeApi";
import { renderFeed } from "./test/harness";

/**
 * AN-083: the feed shows the placeholder where an entry's `maskedFields` names its text (a
 * comment and a system note), never the text or HTML the API sent; a real text that reads
 * like this marker is text. The UI decides from the list only.
 */
const MARKER = "[CID masked]";

describe("masked activity entries (AN-083)", () => {
  it("shows the placeholder for a masked comment and system note, a lookalike as text", async () => {
    installFakeActivityApi({
      entries: [
        makeEntry({
          kind: "comment",
          textMd: MARKER,
          maskedFields: ["textMd", "entityRef", "eventRef", "attachments"],
        }),
        makeEntry({
          kind: "system",
          textMd: MARKER,
          maskedFields: ["textMd", "entityRef", "eventRef"],
        }),
        makeEntry({ kind: "comment", actorId: "avogel", textMd: MARKER, maskedFields: [] }),
      ],
    });
    await renderFeed();
    const list = await screen.findByRole("list", { name: /activity/i });
    const items = Array.from(list.children) as HTMLElement[];
    const [comment, note, lookalike] = items;
    expect(comment?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(comment?.textContent).not.toContain(MARKER);
    expect(note?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(note?.textContent).not.toContain(MARKER);
    expect(lookalike?.querySelector("[data-cid-masked]")).toBeNull();
    expect(lookalike?.textContent).toContain(MARKER);
  });
});
