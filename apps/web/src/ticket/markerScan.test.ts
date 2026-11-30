import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

/**
 * AN-079: the web decides what is masked from the API's `maskedFields` only. No module of the
 * app compares a value with the CID marker or even holds it, so a real text that reads like
 * the marker is shown as text. Tests and their fixtures may serve the marker (to prove that).
 */
const SRC = resolve(import.meta.dirname, "..");

/** The marker in any spelling a module could compare with, and the old helpers' names. */
const MARKER_PATTERNS: readonly RegExp[] = [
  /cid\s*masked\s*\]/i,
  /\bisCidMasked\b/,
  /\bCID_MASK\b/,
];

function isTestFile(file: string): boolean {
  return /\.test\.tsx?$/.test(file) || file.split("/").includes("test");
}

function sources(): string[] {
  return readdirSync(SRC, { recursive: true, encoding: "utf8" })
    .map((file) => file.replaceAll("\\", "/"))
    .filter((file) => /\.tsx?$/.test(file) && !file.endsWith(".d.ts"));
}

function holdsMarker(text: string): boolean {
  return MARKER_PATTERNS.some((pattern) => pattern.test(text));
}

describe("the CID marker in the web source (AN-079)", () => {
  it("is in no module of the app: every masked field comes from maskedFields", () => {
    const modules = sources().filter((file) => !isTestFile(file));
    expect(modules.length).toBeGreaterThan(100);
    const offending = modules.filter((file) => holdsMarker(readFileSync(`${SRC}/${file}`, "utf8")));
    expect(offending).toEqual([]);
  });

  it("finds the marker where the tests serve it (the scan sees what it looks for)", () => {
    expect(holdsMarker(readFileSync(`${SRC}/ticket/test/fixtures.ts`, "utf8"))).toBe(true);
    expect(holdsMarker('if (value === "[CID masked]")')).toBe(true);
    expect(holdsMarker("isCidMasked(title)")).toBe(true);
    expect(holdsMarker('isMasked(ticket, "title")')).toBe(false);
  });
});
