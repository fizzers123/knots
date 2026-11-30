import { describe, expect, it } from "vitest";

import {
  candidateIds,
  ctiOfAttributes,
  idsInData,
  pastValidity,
  quotedIds,
  refusalOf,
  sightable,
  sightingsOf,
} from "./model";
import { C2, ctiAttribute, indicator, NOW, OLD, run } from "./test/fixtures";

describe("the CTI attribute of an entity", () => {
  it("reads each instance's indicators with their state", () => {
    const [source] = ctiOfAttributes({
      os: "ignored",
      "cti.cti-mock": ctiAttribute(
        indicator(C2),
        indicator(OLD, { state: "revoked", active: false }),
      ),
    });
    expect(source?.instanceId).toBe("cti-mock");
    expect(source?.active).toBe(true);
    expect(source?.indicators.map((i) => [i.stixId, i.state, i.active])).toEqual([
      [C2, "active", true],
      [OLD, "revoked", false],
    ]);
  });

  it("drops what does not pass: bad ids, states, TLPs, confidence and instance names", () => {
    const [source, ...rest] = ctiOfAttributes({
      "cti.cti-mock": ctiAttribute(
        indicator("report--4c1f9a2e-7b3d-5e60-8a1c-2d4e6f8a0b13"),
        indicator(C2, { state: "zombie" }),
        indicator(OLD, { tlp: "purple", confidence: 300, producer: "" }),
      ),
      "cti.Not A Slug": ctiAttribute(indicator(C2)),
      "cti.cti-other": "not an object",
    });
    expect(rest).toEqual([]);
    expect(source?.indicators).toHaveLength(1);
    expect(source?.indicators[0]).toMatchObject({
      stixId: OLD,
      tlp: undefined,
      confidence: undefined,
      producer: undefined,
    });
  });

  it("an active flag only counts with the state active", () => {
    const [source] = ctiOfAttributes({
      "cti.cti-mock": ctiAttribute(indicator(C2, { state: "expired", active: true })),
    });
    expect(source?.indicators[0]?.active).toBe(false);
    expect(source?.active).toBe(false);
  });

  it("an indicator past its validity is no longer sightable", () => {
    const [source] = ctiOfAttributes({
      "cti.cti-mock": ctiAttribute(indicator(C2, { validUntil: "2026-10-29T00:00:00+00:00" })),
    });
    const expired = source?.indicators[0];
    expect(expired && pastValidity(expired, NOW)).toBe(true);
    expect(expired && sightable(expired, NOW)).toBe(false);
  });

  it("AMBER+STRICT and RED never leave the bank", () => {
    for (const tlp of ["amber_strict", "red"]) {
      const [source] = ctiOfAttributes({
        "cti.cti-mock": ctiAttribute(indicator(C2, { tlp })),
      });
      const found = source?.indicators[0];
      expect(found && sightable(found, NOW)).toBe(false);
    }
  });
});

describe("the incident's candidate entities", () => {
  it("reads backticked ids in the title and the description", () => {
    expect(
      quotedIds(
        "C2 `203.0.113.47` reached",
        "Domain `update-check.example`, host `device:laptop-zh-0412`, hash `" +
          "a".repeat(64) +
          "`, mail `jmeier@example-privatbank.example`",
      ),
    ).toEqual(["ip:203.0.113.47", "domain:update-check.example", `file:${"a".repeat(64)}`]);
  });

  it("reads addresses, hashes and entity ids from a context section", () => {
    expect(
      idsInData({
        indicatorTraffic: [{ dstIp: "203.0.113.47", bytes: 100 }],
        dns: [{ domain: "update-check.example" }],
        note: "LAPTOP-ZH-0412.corp.example",
        sha256: "b".repeat(64),
        ref: "domain:invoices-portal.example",
      }),
    ).toEqual([
      "ip:203.0.113.47",
      "domain:update-check.example",
      `file:${"b".repeat(64)}`,
      "domain:invoices-portal.example",
    ]);
  });

  it("keeps ip, domain and file ids only, each once, within the limit", () => {
    expect(
      candidateIds(
        [
          ["ip:203.0.113.47", "user:jmeier"],
          ["ip:203.0.113.47", "domain:update-check.example", "device:laptop-zh-0412"],
        ],
        5,
      ),
    ).toEqual(["ip:203.0.113.47", "domain:update-check.example"]);
    expect(candidateIds([["ip:192.0.2.1", "ip:192.0.2.2", "ip:192.0.2.3"]], 2)).toHaveLength(2);
  });
});

describe("the sighting runs", () => {
  it("reads each state from the run, the outcome from the read-back, never published without one", () => {
    const published = {
      data: {
        instanceId: "cti-mock",
        collectionId: "f2f265ab-38aa-5470-bad4-875f14209a37",
        outcome: "published",
        servedId: "sighting--7b1e2c3d-4f5a-5b6c-8d7e-9f0a1b2c3d4e",
        markingConfirmed: true,
        checkedAt: "2026-10-30T08:10:00Z",
      },
    };
    const found = sightingsOf([
      run({ id: "a", createdAt: "2026-10-30T08:01:00Z" }),
      run({ id: "b", status: "queued", createdAt: "2026-10-30T08:02:00Z" }),
      run({ id: "c", status: "succeeded", result: published, createdAt: "2026-10-30T08:03:00Z" }),
      run({
        id: "d",
        status: "succeeded",
        result: { data: { ...published.data, outcome: "not_confirmed", servedId: null } },
        createdAt: "2026-10-30T08:04:00Z",
      }),
      run({ id: "e", status: "succeeded", result: {}, createdAt: "2026-10-30T08:05:00Z" }),
      run({ id: "f", status: "rejected", createdAt: "2026-10-30T08:06:00Z" }),
      run({ id: "g", actionId: "endpoint.isolate", createdAt: "2026-10-30T08:07:00Z" }),
      run({ id: "h", idempotencyKey: "client-key-123", createdAt: "2026-10-30T08:08:00Z" }),
    ]);
    expect(found.map((s) => [s.runId, s.state])).toEqual([
      ["f", "rejected"],
      ["e", "not_confirmed"],
      ["d", "not_confirmed"],
      ["c", "published"],
      ["b", "sending"],
      ["a", "waiting_for_approval"],
    ]);
    expect(found.find((s) => s.runId === "a")?.indicatorId).toBe(C2);
  });

  it.each([
    ["cti-sightings: sighting_leaks_internal_value", "sighting_leaks_internal_value"],
    ["taxii-cti-publish: testing_dry_run_only (CG14)", "testing_dry_run_only"],
    ["cti-sightings: indicator_not_active", "indicator_not_active"],
    ["taxii-cti-publish: HTTP 503", "cti_outage"],
    ["taxii-cti: connection failed (ConnectError)", "cti_outage"],
    ["taxii-cti-publish: timed out", "cti_outage"],
  ])("maps the failure %s to %s", (error, code) => {
    expect(refusalOf({ error })).toBe(code);
  });

  it("an unknown failure has no reason, so its text is never shown", () => {
    expect(refusalOf({ error: "something about LAPTOP-ZH-0412 and 192.0.2.10" })).toBeUndefined();
    expect(refusalOf({ error: "not_a_known_code_sighting_leaks" })).toBeUndefined();
    expect(refusalOf({ error: 42 })).toBeUndefined();
    expect(refusalOf(null)).toBeUndefined();
  });
});
