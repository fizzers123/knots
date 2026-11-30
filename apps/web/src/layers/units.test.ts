// @vitest-environment node -- pure functions of the layer views, no DOM needed
import { describe, expect, it } from "vitest";

import { flowsByLayer, bronzeRows, sourceCountsOf } from "../flows/layerBands";
import {
  apiWindow,
  defaultWindow,
  fromLocalInput,
  toLocalInput,
  windowProblem,
} from "../flows/window";
import { flowLayers, layoutBands, bandFlows } from "../admin/topologyBands";
import { normalizeTopology } from "../admin/topology";
import { anyHidden, hasHidden, MASKED, rawLines, visible } from "../ticket/lineage/raw";
import { mayOpenRaw, rawButtonShown, refTarget } from "../ticket/lineage/LineagePanel";
import { operations, schemas } from "@vibesoar/contracts-ts";
import {
  mayDecideReprocess,
  mayDeactivateBackend,
  mayRequestReprocess,
  maySeeLayers,
} from "./access";
import { lastDayWindow, statsWindow, sumDays, STATS_DAYS } from "./api";
import { formatBytes, inputLayer, isLayer, layerKey } from "./format";
import { hasControlCharacter, justificationProblem } from "./justification";

/**
 * Every role of the policy, for the role checks. The file tests the pure parts of the layer
 * views (LY-021): the justification rule (BD-001), layer names and the layer a flow reads,
 * sizes, the stats windows, the role checks, the raw view's text, the recorded and reprocess
 * windows, the flows by layer and the topology's bands.
 */
const ROLES = [
  "employee",
  "analyst_l1",
  "analyst_l2",
  "incident_responder",
  "approver",
  "soc_lead",
  "auditor",
  "platform_admin",
];

describe("the justification (BD-001)", () => {
  it("needs 20 to 2000 characters of trimmed plain text", () => {
    expect(justificationProblem("")).toBe("missing");
    expect(justificationProblem("   ")).toBe("missing");
    expect(justificationProblem("too short")).toBe("short");
    expect(justificationProblem(`  ${"x".repeat(19)}  `)).toBe("short");
    expect(justificationProblem("x".repeat(20))).toBeUndefined();
    expect(justificationProblem("x".repeat(2000))).toBeUndefined();
    expect(justificationProblem("x".repeat(2001))).toBe("long");
  });

  it("counts characters as the API does, not UTF-16 units", () => {
    const twentyCodePointsInFortyUtf16Units = "𝔵".repeat(20);
    expect(justificationProblem(twentyCodePointsInFortyUtf16Units)).toBeUndefined();
    expect(justificationProblem("𝔵".repeat(19))).toBe("short");
  });

  it("refuses control characters: C0, DEL, C1 and line breaks", () => {
    for (const code of [0x00, 0x09, 0x0a, 0x0d, 0x1b, 0x7f, 0x85, 0x9f]) {
      const text = `Vendor renamed a field${String.fromCharCode(code)}bank change CHG-1`;
      expect(hasControlCharacter(text), code.toString(16)).toBe(true);
      expect(justificationProblem(text)).toBe("control");
    }
    expect(justificationProblem("Vendor renamed a field, bank change CHG-48292")).toBeUndefined();
  });
});

describe("layer names", () => {
  it("names a layer from the API's value only", () => {
    expect(layerKey("bronze")).toBe("layers.layer.bronze");
    expect(layerKey("gold")).toBe("layers.layer.gold");
    expect(layerKey(undefined)).toBe("layers.layer.unknown");
    expect(layerKey("normalise")).toBe("layers.layer.unknown");
    expect(isLayer("silver")).toBe(true);
    expect(isLayer("platinum")).toBe(false);
  });

  it("derives the layer a flow reads from the layer it writes", () => {
    expect(inputLayer("silver")).toBe("bronze");
    expect(inputLayer("gold")).toBe("silver");
    expect(inputLayer("bronze")).toBeUndefined();
    expect(inputLayer(null)).toBeUndefined();
  });

  it("formats sizes in 1024 steps", () => {
    expect(formatBytes(0, "en")).toBe("0 byte");
    expect(formatBytes(1536, "en")).toBe("1.5 kB");
    expect(formatBytes(12_697_600, "en")).toBe("12.1 MB");
    expect(formatBytes(2 * 1024 ** 3, "en")).toBe("2 GB");
  });
});

describe("windows", () => {
  it("asks for the last 7 UTC days up to the end of today", () => {
    const window = statsWindow(new Date("2026-11-03T14:20:00Z"));
    expect(window).toEqual({ from: "2026-10-28T00:00:00.000Z", to: "2026-11-04T00:00:00.000Z" });
    expect((Date.parse(window.to) - Date.parse(window.from)) / 86_400_000).toBe(STATS_DAYS);
  });

  it("asks for exactly the last 24 hours on whole minutes", () => {
    expect(lastDayWindow(new Date("2026-11-03T14:20:31.500Z"))).toEqual({
      from: "2026-11-02T14:20:00.000Z",
      to: "2026-11-03T14:20:00.000Z",
    });
  });

  it("sums the outcomes of several days", () => {
    const { days } = schemas.GetBronzeStatsResponse.parse({
      from: "2026-11-01T00:00:00Z",
      to: "2026-11-03T00:00:00Z",
      days: [
        { sourceId: "sentinel", day: "2026-11-01", items: 3, emitted: 2, rejected: 1 },
        {
          sourceId: "sentinel",
          day: "2026-11-02",
          items: 4,
          ignored: 3,
          duplicate: 1,
          droppedBudget: 2,
        },
      ],
    });
    expect(sumDays(days ?? [])).toEqual({
      items: 7,
      emitted: 2,
      ignored: 3,
      rejected: 1,
      duplicate: 1,
      dropped: 2,
    });
  });

  it("checks a recorded window: order, future, how far back, how long", () => {
    const now = new Date("2026-11-03T12:00:00");
    const rules = { backDays: 7, maxDays: 7 };
    expect(windowProblem("2026-11-02T12:00", "2026-11-03T12:00", now, rules)).toBeUndefined();
    expect(windowProblem("", "2026-11-03T12:00", now, rules)).toBe("invalid");
    expect(windowProblem("2026-11-03T12:00", "2026-11-02T12:00", now, rules)).toBe("order");
    expect(windowProblem("2026-11-03T10:00", "2026-11-03T13:00", now, rules)).toBe("future");
    expect(windowProblem("2026-10-26T11:00", "2026-10-27T12:00", now, rules)).toBe("tooOld");
    expect(
      windowProblem("2026-10-27T12:00", "2026-11-03T12:00", now, { backDays: 14, maxDays: 6 }),
    ).toBe("tooLong");
  });

  it("round-trips the inputs' local values and caps the end at now", () => {
    const now = new Date("2026-11-03T12:00:30");
    expect(fromLocalInput(toLocalInput(new Date("2026-11-03T08:15:00")))).toBe(
      new Date("2026-11-03T08:15:00").toISOString(),
    );
    expect(fromLocalInput("not a date")).toBeUndefined();
    expect(fromLocalInput("2026-11-03T08:15<script>")).toBeUndefined();
    const window = defaultWindow(now);
    expect(window.to).toBe("2026-11-03T12:00");
    expect(window.from).toBe("2026-11-02T12:00");
    const api = apiWindow("2026-11-03T11:00", "2026-11-03T12:01", now);
    expect(api.to).toBe(now.toISOString());
  });
});

describe("who sees and does what (mirrors the policy)", () => {
  it.each(ROLES)("%s", (role) => {
    const roles = [role];
    expect(maySeeLayers(roles)).toBe(["platform_admin", "soc_lead", "auditor"].includes(role));
    expect(mayDeactivateBackend(roles)).toBe(role === "platform_admin");
    expect(mayRequestReprocess(roles)).toBe(role === "platform_admin");
    expect(mayDecideReprocess(roles)).toBe(role === "soc_lead");
    expect(mayOpenRaw(roles)).toBe(["analyst_l2", "incident_responder"].includes(role));
  });

  it("never offers the raw view next to an excluded role (LG6)", () => {
    expect(mayOpenRaw(["analyst_l2", "auditor"])).toBe(false);
    expect(mayOpenRaw(["incident_responder", "platform_admin"])).toBe(false);
    expect(mayOpenRaw(["analyst_l2", "incident_responder", "soc_lead"])).toBe(true);
    expect(mayOpenRaw(undefined)).toBe(false);
    expect(maySeeLayers(["superuser"])).toBe(false);
  });

  it("shows the raw button only when the API allows it, for a recorded item and a valid id", () => {
    const lineage = operations["getTicketLineage"]?.response as {
      signals: Parameters<typeof rawButtonShown>[0][];
    };
    const [recorded, history] = lineage.signals;
    if (recorded === undefined || history === undefined) throw new Error("fixture");
    expect(rawButtonShown(recorded, ["analyst_l2"])).toBe(true);
    expect(rawButtonShown(recorded, ["analyst_l1"])).toBe(false);
    expect(rawButtonShown(recorded, ["auditor"])).toBe(false);
    expect(rawButtonShown({ ...recorded, rawViewable: false }, ["analyst_l2"])).toBe(false);
    expect(rawButtonShown({ ...recorded, signalId: "../raw" }, ["analyst_l2"])).toBe(false);
    expect(rawButtonShown(history, ["analyst_l2"])).toBe(false);
  });

  it("links input refs only where the reader may follow them", () => {
    expect(refTarget("ticket:SEC-INC-48213")).toEqual({
      kind: "ticket",
      ticketId: "SEC-INC-48213",
    });
    expect(refTarget("device:LAPTOP-ZH-0412")).toEqual({
      kind: "entity",
      entityId: "device:LAPTOP-ZH-0412",
    });
    for (const text of [
      "connector:entra-id@2",
      "signal:3f8a1c5e-7b2d-5e4f-9a1c-3e5f7a9b1c2d",
      "ticket:../admin",
      "ticket:javascript:alert(1)",
      "unknownkind:x",
    ]) {
      expect(refTarget(text), text).toEqual({ kind: "text" });
    }
  });
});

describe("the raw view's text", () => {
  it("prints JSON lines in stored order and marks masked fields", () => {
    const lines = rawLines(
      { alertId: "da637f0c1e2b", user: { upn: MASKED, name: "x" }, tags: ["a", MASKED] },
      ["user.upn", "tags.1"],
    );
    expect(lines.map((line) => line.text)).toEqual([
      "{",
      '"alertId": "da637f0c1e2b",',
      '"user": {',
      '"upn": "[masked]",',
      '"name": "x"',
      "},",
      '"tags": [',
      '"a",',
      '"[masked]"',
      "]",
      "}",
    ]);
    expect(lines.filter((line) => line.masked).map((line) => line.text)).toEqual([
      '"upn": "[masked]",',
      '"[masked]"',
    ]);
    expect(lines.map((line) => line.depth)).toEqual([0, 1, 1, 2, 2, 1, 1, 2, 2, 1, 0]);
  });

  it("marks everything under a masked object, and a [masked] value without a path", () => {
    const lines = rawLines({ uebaHr: { score: 3 }, other: MASKED }, ["uebaHr"]);
    expect(lines.filter((line) => line.masked).map((line) => line.text)).toEqual([
      '"uebaHr": {',
      '"score": 3',
      "},",
      '"other": "[masked]"',
    ]);
  });

  it("prints empty containers, numbers, booleans and null", () => {
    expect(rawLines({ a: [], b: {}, c: 1.5, d: true, e: null }, []).map((l) => l.text)).toEqual([
      "{",
      '"a": [],',
      '"b": {},',
      '"c": 1.5,',
      '"d": true,',
      '"e": null',
      "}",
    ]);
  });

  it("shows hidden characters as escapes (bidi, zero width, controls)", () => {
    expect(visible("abc‮def")).toBe("abc\\u202Edef");
    expect(visible("a⁦b⁩c​d﻿e\u0085f")).toBe("a\\u2066b\\u2069c\\u200Bd\\uFEFFe\\u0085f");
    expect(visible("tag\u{E0041}")).toBe("tag\\u{E0041}");
    expect(visible("plain <b>text</b>")).toBe("plain <b>text</b>");
    expect(hasHidden("a‮b")).toBe(true);
    expect(hasHidden("plain")).toBe(false);
    expect(anyHidden({ ok: ["x", { "ke‮y": 1 }] })).toBe(true);
    expect(anyHidden({ ok: ["x", { key: "⁧" }] })).toBe(true);
    expect(anyHidden({ ok: ["x", 1, null] })).toBe(false);
    const [line] = rawLines({ "evil‮": "gpj.exe‮txt" }, []).slice(1);
    expect(line?.text).toBe('"evil\\u202E": "gpj.exe\\u202Etxt"');
  });
});

const SOURCES =
  schemas.GetLayersResponse.parse({
    ...(operations["getLayers"]?.response as Record<string, unknown>),
    sources: [
      {
        sourceId: "defender-xdr",
        classification: "confidential",
        bronzeEnabled: true,
        bronzeItems: 12400,
      },
      { sourceId: "portal", classification: "cid", bronzeEnabled: false },
    ],
  }).sources ?? [];

function flow(id: string, layer: string | undefined, sourceId: string | null) {
  return schemas.GetFlowResponse.parse({
    id,
    name: id,
    stage: layer === "silver" ? "normalise" : "score",
    sourceId,
    description: "",
    repositoryPath: `flows/${id}/`,
    enabled: true,
    ...(layer === undefined ? {} : { layer }),
  });
}

describe("the flows by layer", () => {
  it("bands flows by the API's layer and lists flows without one apart", () => {
    const flows = [
      flow("defender-xdr-normalise", "silver", "defender-xdr"),
      flow("simple-ueba", "gold", null),
      flow("mystery", undefined, null),
    ];
    const bands = flowsByLayer(flows);
    expect(bands.silver.map((f) => f.id)).toEqual(["defender-xdr-normalise"]);
    expect(bands.gold.map((f) => f.id)).toEqual(["simple-ueba"]);
    expect(bands.unknown.map((f) => f.id)).toEqual(["mystery"]);
  });

  it("lists every source with its counts and the Silver flows that read it", () => {
    const flows = [
      flow("defender-xdr-normalise", "silver", "defender-xdr"),
      flow("sentinel-normalise", "silver", "sentinel"),
      flow("cmdb-service-context", "gold", "servicenow-cmdb"),
    ];
    const rows = bronzeRows(SOURCES, flows);
    expect(rows.map((row) => row.sourceId)).toEqual(["defender-xdr", "portal", "sentinel"]);
    expect(rows[0]?.counts?.bronzeItems).toBe(12400);
    expect(rows[0]?.readers.map((f) => f.id)).toEqual(["defender-xdr-normalise"]);
    expect(rows[2]?.counts).toBeUndefined();
    expect(sourceCountsOf(flows[0] as (typeof flows)[0], SOURCES)?.sourceId).toBe("defender-xdr");
    expect(sourceCountsOf(flows[2] as (typeof flows)[0], SOURCES)).toBeUndefined();
  });
});

describe("the topology's bands", () => {
  const topology = normalizeTopology(
    operations["getTopology"]?.response as Parameters<typeof normalizeTopology>[0],
  );

  it("keeps the same nodes, in capability order, with their Bronze counts", () => {
    const bands = layoutBands(topology, new Map(), SOURCES);
    expect(bands.bronze.map((b) => b.node.id).sort()).toEqual(
      topology.nodes.map((n) => n.id).sort(),
    );
    const xdr = bands.bronze.find((b) => b.node.id === "defender-xdr");
    expect(xdr?.bronze?.bronzeItems).toBe(12400);
  });

  it("puts each flow in the band of the API's layer, unknown ones apart", () => {
    const flows = bandFlows(topology.nodes);
    expect(flows.length).toBeGreaterThan(0);
    const first = flows[0]?.flowId ?? "";
    const layers = flowLayers([{ id: first, layer: "silver" }, { id: "other" }]);
    expect([...layers.entries()]).toEqual([[first, "silver"]]);
    const bands = layoutBands(topology, layers, SOURCES);
    expect(bands.silver.flows.map((f) => f.flowId)).toEqual([first]);
    expect(bands.gold.flows).toEqual([]);
    expect(bands.unknown.map((f) => f.flowId)).toEqual(
      flows.map((f) => f.flowId).filter((id) => id !== first),
    );
    expect(bands.silver.stores.map((s) => s.key)).toEqual(["signals24h", "entities", "edges"]);
    expect(bands.gold.stores.map((s) => s.key)).toEqual([
      "workItems",
      "actionRuns24h",
      "auditRecords",
    ]);
    expect(bands.gold.capabilities.length).toBeGreaterThan(0);
  });
});
