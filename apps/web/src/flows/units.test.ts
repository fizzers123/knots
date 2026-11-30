import { describe, expect, it } from "vitest";

import { ApiError } from "../shell/api";
import { flowErrorKey, type FlowTestReport, type FlowVersion } from "./api";
import { diffCells, diffLines, isUnchanged } from "./diff";
import { validateDiffSearch } from "./paths";
import { deployBlockers, flowAccess, promoteBlockers, sufficientReport } from "./permissions";
import { demoteHeadings } from "./Notebook";
import { inspectPng } from "./png";
import { FULL_REPORT, PARTIAL_REPORT, version } from "./test/fixtures";

const PNG_1X1 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

describe("inspectPng", () => {
  it("reads the size of a real PNG", () => {
    expect(inspectPng(PNG_1X1)).toEqual({ width: 1, height: 1, bytes: 70 });
  });

  it.each([
    ["empty", ""],
    ["null", null],
    ["not base64", "<svg onload=alert(1)>"],
    ["bad padding", "iVBORw0KGgo"],
    ["an SVG", btoa('<svg xmlns="http://www.w3.org/2000/svg"></svg>')],
    ["a GIF", btoa("GIF89a\x01\x00\x01\x00\x00\x00\x00;------------------------")],
    ["a signature without IHDR", btoa("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIDAT-------------------")],
  ])("rejects %s", (_name, value) => {
    expect(inspectPng(value)).toBeUndefined();
  });
});

describe("diff", () => {
  it("diffs lines with additions and removals", () => {
    expect(diffLines("a\nb\nc", "a\nc\nd")).toEqual([
      { op: "same", text: "a" },
      { op: "del", text: "b" },
      { op: "same", text: "c" },
      { op: "add", text: "d" },
    ]);
    expect(diffLines("", "x")).toEqual([{ op: "add", text: "x" }]);
  });

  it("matches cells, pairs changed ones and keeps added and removed", () => {
    const md = (source: string) => ({ cellType: "markdown", source });
    const code = (source: string) => ({ cellType: "code", source });
    const changes = diffCells(
      [md("# T"), code("x = 1"), code("y = 2"), md("old note")],
      [md("# T"), code("x = 10"), code("y = 2"), code("z = 3")],
    );
    expect(changes.map((change) => change.kind)).toEqual([
      "same",
      "changed",
      "same",
      "removed",
      "added",
    ]);
    const changed = changes[1];
    expect(changed?.kind === "changed" ? changed.lines : []).toEqual([
      { op: "del", text: "x = 1" },
      { op: "add", text: "x = 10" },
    ]);
    expect(isUnchanged(diffCells([code("a")], [code("a")]))).toBe(true);
  });
});

describe("validateDiffSearch", () => {
  it("keeps valid versions only and passes other params through", () => {
    expect(validateDiffSearch({ from: "1", to: 2, entity: "x" })).toEqual({
      from: 1,
      to: 2,
      entity: "x",
    });
    expect(validateDiffSearch({ from: "0", to: "1e3" })).toEqual({});
  });
});

describe("access and rules", () => {
  it("lets only platform_admin manage and soc_lead read", () => {
    expect(flowAccess(["platform_admin"])).toBe("manage");
    expect(flowAccess(["soc_lead"])).toBe("read");
    expect(flowAccess(["soc_lead", "platform_admin"])).toBe("manage");
    for (const role of [
      "analyst_l1",
      "analyst_l2",
      "incident_responder",
      "approver",
      "auditor",
      "employee",
      "unknown",
    ]) {
      expect(flowAccess([role])).toBe("none");
    }
    expect(flowAccess(undefined)).toBe("none");
  });

  it("counts only passing reports at 100%", () => {
    expect(sufficientReport(FULL_REPORT)).toBe(true);
    expect(sufficientReport(PARTIAL_REPORT)).toBe(false);
    expect(sufficientReport({ ...FULL_REPORT, passed: false })).toBe(false);
    expect(sufficientReport({ ...FULL_REPORT, testsRun: 0 })).toBe(false);
    expect(sufficientReport({ ...FULL_REPORT, coveragePercent: 99.99 })).toBe(false);
    expect(sufficientReport(null)).toBe(false);
  });

  const v2 = version(2) as unknown as FlowVersion;
  const report = FULL_REPORT as FlowTestReport;

  it("never lets the author promote", () => {
    expect(promoteBlockers(v2, report, "admin1", "match").map((b) => b.key)).toEqual([
      "flows.blocker.ownCommit",
    ]);
    expect(promoteBlockers(v2, report, "admin2", "match")).toEqual([]);
  });

  it("deploys only tested or retired versions with a sufficient report", () => {
    expect(deployBlockers(v2, report).map((b) => b.key)).toEqual(["flows.blocker.alreadyInTest"]);
    const tested = { ...v2, status: "tested" } as FlowVersion;
    expect(deployBlockers(tested, report)).toEqual([]);
    expect(deployBlockers(tested, PARTIAL_REPORT as FlowTestReport).map((b) => b.key)).toEqual([
      "flows.blocker.coverage",
    ]);
  });
});

describe("demoteHeadings", () => {
  it("moves notebook headings below the page's section heading", () => {
    expect(demoteHeadings("<h1>A</h1><H2 class=x>B</H2><h5>C</h5><hr><header>")).toBe(
      "<h3>A</h3><h4 class=x>B</h4><h6>C</h6><hr><header>",
    );
  });
});

describe("flowErrorKey reasons (KN-014)", () => {
  it("prefers details.reason over the generic code and ignores unknown reasons", () => {
    expect(flowErrorKey(new ApiError("http", 403, "forbidden", "own_deployment"))).toBe(
      "flows.error.ownDeployment",
    );
    expect(flowErrorKey(new ApiError("http", 409, "conflict", "test_run_missing"))).toBe(
      "flows.error.testRunMissing",
    );
    expect(flowErrorKey(new ApiError("http", 409, "conflict", "something_new"))).toBe(
      "flows.error.conflict",
    );
    expect(flowErrorKey(new ApiError("http", 403, "own_commit"))).toBe("flows.error.ownCommit");
  });
});
