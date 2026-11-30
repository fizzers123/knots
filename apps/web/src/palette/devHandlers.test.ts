import { schemas } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { DEV_SEARCH_HITS, devSearch } from "./devHandlers";

describe("dev search: filters like the API, inside the demo scenario's fictional ids", () => {
  it("answers in the contract's shape", () => {
    expect(schemas.SearchResponse.parse(DEV_SEARCH_HITS)).toEqual(DEV_SEARCH_HITS);
  });

  it("filters by id and title, case-insensitive", () => {
    expect(devSearch("88").map((hit) => hit.id)).toEqual([
      "firewall_rule:fw-zh-01-88",
      "FW-CHG-48231",
    ]);
    expect(devSearch("MEIER").map((hit) => hit.id)).toEqual(["user:jmeier"]);
    expect(devSearch("nothing-like-this")).toEqual([]);
  });
});
