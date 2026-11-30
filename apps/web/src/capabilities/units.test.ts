// @vitest-environment node -- pure functions of the capability pages, no DOM needed
import {
  ConnectorGateRefusal,
  NotebookGateRefusal,
  NotebookRefusal,
  PromotionRefusal,
} from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { appCatalogs, createTranslator } from "../i18n";
import { compactCount, span } from "./format";
import { bronzeSourceOf, flowCandidates, kindOfStem } from "./legacy";
import { REFUSAL_CODES, refusalKey } from "./parts";
import { notebookAddress, notebookHref, notebookTestPath, validateNotebookSearch } from "./paths";
import { parseRequests } from "./requests";
import { promoteBlockers } from "./versions";
import { diffRequests } from "./views";
import type { Flow } from "../flows/api";
import type { NotebookVersion } from "./api";

/**
 * The pure parts of Platform › Capabilities: ids checked before they become links
 * (GP-013), the search of the notebook page, numbers and spans, the file name rules, the
 * declared requests' structural floor and diff, and a translated message for every
 * refusal code of the notebook, gate, flow and connector routes.
 */
const t = createTranslator(appCatalogs(), "en", { strict: true });

describe("ids and links", () => {
  it("accepts a notebook id only as <capability>/<stem>", () => {
    expect(notebookAddress("detection/bronze-defender-xdr")).toEqual({
      capability: "detection",
      stem: "bronze-defender-xdr",
    });
    for (const bad of [
      "payments/gold",
      "detection/../gold",
      "detection/Gold",
      "detection/gold/x",
      "detection/",
      "detection/javascript:alert(1)",
      42,
    ]) {
      expect(notebookAddress(bad), String(bad)).toBeUndefined();
    }
  });

  it("keeps only checked search values", () => {
    expect(
      validateNotebookSearch({
        version: "4",
        view: "evidence",
        flow: "defender-xdr",
        connector: "../x",
        action: "endpoint.isolate",
        from: "0",
        to: "2",
        against: "prod",
        entity: "device:laptop-zh-0412",
      }),
    ).toEqual({
      version: 4,
      view: "evidence",
      flow: "defender-xdr",
      to: 2,
      against: "prod",
      entity: "device:laptop-zh-0412",
    });
    expect(validateNotebookSearch({ view: "admin", version: "1e3", against: "1 or 1" })).toEqual(
      {},
    );
  });

  it("builds the notebook page's href from checked parts", () => {
    expect(
      notebookHref(
        { capability: "detection", stem: "silver-defender-xdr" },
        { flow: "defender-xdr", version: 3, view: "version", extra: "<x>" },
      ),
    ).toBe(
      "/admin/capabilities/detection/notebooks/silver-defender-xdr?view=version&version=3&flow=defender-xdr",
    );
  });
});

describe("numbers and spans", () => {
  it("writes counts and spans as the mockup does", () => {
    expect(
      ["en", 950, 3300, 12_800, 103_400, 1_210_000]
        .slice(1)
        .map((n) => compactCount(n as number, "en")),
    ).toEqual(["950", "3.3k", "12.8k", "103k", "1.21M"]);
    expect([18, 400, 1800, 93_600, 26 * 3600, 3 * 86_400].map((s) => span(s, t))).toEqual([
      "18 s",
      "6 min 40 s",
      "30 min",
      "1 d",
      "1 d",
      "3 d",
    ]);
    expect(span(4 * 3600 + 120, t)).toBe("4 h 2 min");
  });
});

describe("the file name says the kind", () => {
  it("as kind_of_stem does", () => {
    expect(
      [
        "gold",
        "bronze-defender-xdr",
        "bronze-defender-xdr-requests",
        "bronze-",
        "silver-tenable",
        "decide-detection-rules",
        "act-defender-endpoint-endpoint-isolate",
        "enrich-service-context",
        "notes",
      ].map(kindOfStem),
    ).toEqual([
      "gold",
      "bronze_intake",
      "bronze_requests",
      undefined,
      "silver",
      "decide",
      "act",
      "enrich",
      undefined,
    ]);
    expect(bronzeSourceOf("bronze-defender-xdr-requests")).toBe("defender-xdr");
    expect(bronzeSourceOf("silver-defender-xdr")).toBeUndefined();
  });

  it("finds the flow a Silver or Decide notebook continues", () => {
    const flows = [
      { id: "defender-xdr", stage: "normalise", sourceId: "defender-xdr" },
      { id: "simple-detection", stage: "detect", decisionPoint: "detection_rules" },
      { id: "route", stage: "route" },
    ] as unknown as Flow[];
    expect(flowCandidates("silver-defender-xdr", "detection/silver-defender-xdr", flows)).toEqual([
      "defender-xdr",
    ]);
    expect(
      flowCandidates("decide-detection-rules", "detection/decide-detection-rules", flows),
    ).toEqual(["simple-detection"]);
    expect(flowCandidates("gold", "detection/gold", flows)).toEqual([]);
  });
});

describe("declared requests", () => {
  it("keep what fits the structural floor and count the rest", () => {
    const parsed = parseRequests({
      alerts: { effect: "read", method: "GET", path: "/alerts", query: { top: "{{ page.size }}" } },
      write: { effect: "delete", method: "GET", path: "/x" },
      Bad: { effect: "read", method: "GET", path: "/x" },
      long: { effect: "read", method: "GET", path: "x".repeat(501) },
      query: { effect: "read", method: "GET", path: "/x", query: { a: 1 } },
    });
    expect([...parsed.requests.keys()]).toEqual(["alerts"]);
    expect(parsed.invalid).toBe(4);
    expect(parseRequests("nope")).toEqual({ requests: new Map(), invalid: 0 });
  });

  it("diff by request name and field", () => {
    const before = parseRequests({
      alerts: { effect: "read", method: "GET", path: "/alerts", paging: { strategy: "next_link" } },
      gone: { effect: "read", method: "GET", path: "/gone" },
    }).requests;
    const after = parseRequests({
      alerts: { effect: "read", method: "GET", path: "/alerts", paging: { strategy: "cursor" } },
      added: { effect: "read", method: "GET", path: "/added" },
    }).requests;
    expect(diffRequests(before, after).map((c) => [c.name, c.kind])).toEqual([
      ["added", "added"],
      ["alerts", "changed"],
      ["gone", "removed"],
    ]);
  });
});

describe("refusals", () => {
  it("translates every refusal code of the gate, the notebook, flow and connector routes", () => {
    const codes = new Set([
      ...Object.values(NotebookGateRefusal),
      ...Object.values(NotebookRefusal),
      ...Object.values(PromotionRefusal),
      ...Object.values(ConnectorGateRefusal),
    ]);
    for (const code of codes) {
      expect(REFUSAL_CODES).toContain(code);
      const text = t(refusalKey(code) ?? "missing");
      expect(text, code).not.toContain(code);
      expect(text.length, code).toBeGreaterThan(10);
    }
    expect(refusalKey("<script>")).toBeUndefined();
  });

  it("blocks the author and the deployer from promoting (four-eyes)", () => {
    const version = {
      version: 4,
      status: "in_test",
      author: "admin1",
      deployedBy: "admin3",
    } as unknown as NotebookVersion;
    expect(promoteBlockers(version, "admin1")).toEqual(["capabilities.refusal.own_commit"]);
    expect(promoteBlockers(version, "admin3")).toEqual(["capabilities.refusal.own_deployment"]);
    expect(promoteBlockers(version, "admin2")).toEqual([]);
  });
});

describe("the test of a notebook in its kind's folder (FT-012)", () => {
  it("is in tests/ at the root of the capability folder", () => {
    expect(notebookTestPath("detection/bronze-defender-xdr")).toBe(
      "capabilities/detection/tests/test_bronze_defender_xdr.py",
    );
    expect(notebookTestPath("ticketing/gold")).toBe("capabilities/ticketing/tests/test_gold.py");
  });
});
