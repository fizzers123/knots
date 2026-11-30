import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));
const bin = (name: string) => join(root, "node_modules", ".bin", name);
const out = mkdtempSync(join(tmpdir(), "vibesoar-orval-"));
const tampered = mkdtempSync(join(tmpdir(), "vibesoar-orval-tampered-"));
const committed = join(root, "src", "generated");

function files(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(dir, join(entry.parentPath, entry.name)))
    .sort();
}

function differences(fresh: string, kept: string): string[] {
  const names = [...new Set([...files(fresh), ...files(kept)])].sort();
  return names.filter((file) => {
    const readOrNull = (dir: string) =>
      files(dir).includes(file) ? readFileSync(join(dir, file), "utf8") : null;
    return readOrNull(fresh) !== readOrNull(kept);
  });
}

afterAll(() => {
  rmSync(out, { recursive: true, force: true });
  rmSync(tampered, { recursive: true, force: true });
});

describe("VL-9: generated code is never edited by hand", () => {
  it("matches a fresh orval run (run `pnpm --filter @vibesoar/contracts-ts generate`)", () => {
    execFileSync(bin("orval"), [], { cwd: root, env: { ...process.env, ORVAL_OUT: out } });
    execFileSync(
      bin("prettier"),
      ["--config", join(root, "../../.prettierrc.json"), "--write", out],
      {
        cwd: root,
      },
    );
    expect(files(out)).toEqual(files(committed));
    for (const file of files(committed)) {
      expect(readFileSync(join(out, file), "utf8"), file).toBe(
        readFileSync(join(committed, file), "utf8"),
      );
    }
    expect(differences(out, committed)).toEqual([]);
  }, 120_000);

  it("finds a hand edit, a new file and a missing file against the fresh run", () => {
    cpSync(out, tampered, { recursive: true });
    const [first, second] = files(tampered) as [string, string];
    writeFileSync(join(tampered, first), `${readFileSync(join(tampered, first), "utf8")}\n`);
    rmSync(join(tampered, second));
    writeFileSync(join(tampered, "handwritten.ts"), "export const x = 1;\n");
    expect(differences(out, tampered)).toEqual([first, second, "handwritten.ts"].sort());
  });
});
