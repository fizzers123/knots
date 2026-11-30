import { describe, expect, it } from "vitest";

import { openedItem, pushRecent, RECENT_LIMIT, type RecentItem } from "./recent";

describe("openedItem", () => {
  it("knows work items, their peek, entities and rules", () => {
    expect(openedItem("/tickets/SEC-INC-48213", {})).toEqual({
      kind: "ticket",
      id: "SEC-INC-48213",
    });
    expect(openedItem("/queues/soc-l2", { peek: "FW-REQ-31402" })).toEqual({
      kind: "ticket",
      id: "FW-REQ-31402",
    });
    expect(openedItem("/entities/user%3Ajmeier", {})).toEqual({
      kind: "entity",
      id: "user:jmeier",
    });
    expect(openedItem("/rules/88", {})).toEqual({ kind: "rule", id: "88" });
  });

  it("ignores lists, pages, sub-pages and anything malformed", () => {
    for (const path of [
      "/",
      "/queues/soc-l2",
      "/approvals",
      "/tickets/SEC-INC-48213/activity",
      "/tickets/not-an-id",
      "/entities/%E0%A4%A",
      "/rules/eighty",
      "/admin/flows/defender-xdr-normalise",
    ]) {
      expect(openedItem(path, {}), path).toBeUndefined();
    }
    expect(openedItem("/", { peek: "<script>" })).toBeUndefined();
    expect(openedItem("/", { peek: 42 })).toBeUndefined();
  });
});

describe("pushRecent", () => {
  it("puts the latest first, once, and keeps at most the limit", () => {
    let list: RecentItem[] = [];
    for (let n = 0; n < RECENT_LIMIT + 2; n += 1) {
      list = pushRecent(list, { kind: "rule", id: String(n) });
    }
    expect(list).toHaveLength(RECENT_LIMIT);
    expect(list[0]).toEqual({ kind: "rule", id: String(RECENT_LIMIT + 1) });
    list = pushRecent(list, { kind: "rule", id: "4" });
    expect(list.map((item) => item.id)).toEqual(["4", "6", "5", "3", "2"]);
  });
});
