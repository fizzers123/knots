import type { RunLike } from "../model";

/**
 * Fictional CTI data for the AN-036 tests: documentation addresses, `.example` domains,
 * made-up STIX ids, the demo people.
 */
export const C2 = "indicator--4c1f9a2e-7b3d-5e60-8a1c-2d4e6f8a0b13";
export const OLD = "indicator--5d2a0b3f-8c4e-5f71-9b2d-3e5f7a9b1c24";
export const NOW = Date.parse("2026-10-30T09:00:00Z");

export function indicator(stixId: string, overrides: Record<string, unknown> = {}) {
  return {
    stixId,
    version: "2026-10-28T06:00:00+00:00",
    indicatorTypes: ["malicious-activity"],
    confidence: 85,
    validFrom: "2026-10-01T00:00:00+00:00",
    validUntil: "2027-10-01T00:00:00+00:00",
    tlp: "amber",
    producer: "Example National CERT (fictional)",
    collectionId: "ebc76be2-9180-5b2d-810d-269de39a3b17",
    state: "active",
    active: true,
    ...overrides,
  };
}

export function ctiAttribute(...indicators: Record<string, unknown>[]) {
  return {
    source: "taxii-cti",
    active: indicators.some((i) => i.active === true),
    indicators,
  };
}

export function run(overrides: Partial<RunLike>): RunLike {
  return {
    id: "00000000-0000-4000-8000-000000000001",
    actionId: "cti.publish_objects",
    status: "waiting_for_approval",
    idempotencyKey: "cti-sighting:7b1e2c3d-4f5a-5b6c-8d7e-9f0a1b2c3d4e",
    params: {
      collectionId: "f2f265ab-38aa-5470-bad4-875f14209a37",
      objects: [
        { type: "identity", id: "identity--1b3d5f70-9a2c-5e4b-8d6f-0a1c3e5b7d90" },
        {
          type: "sighting",
          id: "sighting--7b1e2c3d-4f5a-5b6c-8d7e-9f0a1b2c3d4e",
          sighting_of_ref: C2,
        },
      ],
    },
    result: null,
    requestedBy: "rkeller",
    approvedBy: null,
    createdAt: "2026-10-30T08:00:00Z",
    finishedAt: null,
    ...overrides,
  };
}
