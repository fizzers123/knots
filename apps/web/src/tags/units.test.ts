import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { ApiError } from "../shell/api";
import { tagErrorKey } from "./api";
import { messages } from "./messages";
import {
  addableTags,
  filterableTags,
  isSystemTag,
  isTestItem,
  mayManageTags,
  mayReadTags,
  orderTags,
  SYSTEM_TAG_IDS,
  tagView,
} from "./model";
import { CATALOG } from "./test/fixtures";

describe("the tag rules mirrored from vibesoar_policy.tags, and the strings of the feature", () => {
  it("knows exactly the contract's system tags", () => {
    const contract = readFileSync(
      resolve(import.meta.dirname, "../../../../packages/contracts/src/vibesoar_contracts/tags.py"),
      "utf8",
    );
    const ids = [...contract.matchAll(/^[A-Z_]+_TAG = "([a-z-]+)"$/gm)].map((match) => match[1]);
    expect([...SYSTEM_TAG_IDS].sort()).toEqual(ids.sort());
  });

  it("mirrors tag.read and tag.manage", () => {
    for (const role of [
      "analyst_l1",
      "analyst_l2",
      "incident_responder",
      "soc_lead",
      "approver",
      "auditor",
    ]) {
      expect(mayReadTags([role]), role).toBe(true);
    }
    expect(mayReadTags(["platform_admin"])).toBe(false);
    expect(mayReadTags(["employee"])).toBe(false);
    expect(mayReadTags(undefined)).toBe(false);
    expect(mayManageTags(["soc_lead"])).toBe(true);
    expect(mayManageTags(["analyst_l2", "platform_admin"])).toBe(false);
  });

  it("offers only active team tags not yet on the item, by label", () => {
    expect(addableTags(CATALOG, ["third-party"]).map((tag) => tag.id)).toEqual([
      "phishing-campaign-2026-10",
      "regulator-visible",
    ]);
    expect(addableTags(undefined, [])).toEqual([]);
  });

  it("offers retired team tags too in filters (they stay on items), never system tags", () => {
    expect(filterableTags(CATALOG).map((tag) => tag.id)).toEqual([
      "phishing-campaign-2026-08",
      "phishing-campaign-2026-10",
      "regulator-visible",
      "third-party",
    ]);
  });

  it("shows system tags first and works without the catalog", () => {
    expect(
      orderTags(["third-party", "testing", "migrated-history"], CATALOG).map((t) => t.id),
    ).toEqual(["migrated-history", "testing", "third-party"]);
    expect(tagView("testing", undefined)).toMatchObject({
      system: true,
      color: "warning",
      label: undefined,
    });
    expect(tagView("unknown-tag", undefined)).toMatchObject({ system: false, label: undefined });
    expect(isSystemTag("migrated-history")).toBe(true);
    expect(isTestItem(["testing"])).toBe(true);
    expect(isTestItem(undefined)).toBe(false);
  });

  it("explains refusals from the code and details.reason only", () => {
    expect(tagErrorKey(new ApiError("http", 403, "forbidden", "system_tag"))).toBe(
      "tags.error.systemTag",
    );
    expect(tagErrorKey(new ApiError("http", 422, "validation_failed", "tag_unknown"))).toBe(
      "tags.error.unknown",
    );
    expect(tagErrorKey(new ApiError("http", 409, "conflict", "too_many_tags"))).toBe(
      "tags.error.tooMany",
    );
    expect(tagErrorKey(new ApiError("http", 429, "rate_limited"))).toBe("tags.error.rateLimited");
    expect(tagErrorKey(new ApiError("http", 403, "forbidden", "not_member"))).toBe(
      "tags.error.forbidden",
    );
    expect(tagErrorKey(new ApiError("invalid_response", 200, undefined))).toBe(
      "tags.error.invalidResponse",
    );
    expect(tagErrorKey(new Error("x"))).toBe("tags.error.failed");
  });

  it("keeps every key under tags.", () => {
    expect(Object.keys(messages.en).every((key) => key.startsWith("tags."))).toBe(true);
  });
});
