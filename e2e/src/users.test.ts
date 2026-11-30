import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { forgetSeedFile, totpSeed } from "./users";

describe("totpSeed: a stack with its own one-time code seeds (the homelab, GP-008) names them in KNOTS_DEMO_TOTP_FILE, and every sign-in uses them (AN-065)", () => {
  const dirs: string[] = [];

  afterEach(() => {
    vi.unstubAllEnvs();
    forgetSeedFile();
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function seedFile(text: string): string {
    const dir = mkdtempSync(join(tmpdir(), "an065-"));
    dirs.push(dir);
    const path = join(dir, "demo-totp.txt");
    writeFileSync(path, text);
    return path;
  }

  it("is the published realm seed without a seed file", () => {
    vi.stubEnv("KNOTS_DEMO_TOTP_FILE", "");
    expect(totpSeed("nmarti")).toBe("NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNZWWC4TUNE");
  });

  it("is the stack's own seed from KNOTS_DEMO_TOTP_FILE", () => {
    vi.stubEnv(
      "KNOTS_DEMO_TOTP_FILE",
      seedFile(
        "# the homelab's seeds\nnmarti GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\nadmin1 MFRGGZDFMZTWQ2LK\n",
      ),
    );
    expect(totpSeed("nmarti")).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(totpSeed("admin1")).toBe("MFRGGZDFMZTWQ2LK");
  });

  it("fails for a login the seed file does not name, naming the login only", () => {
    vi.stubEnv("KNOTS_DEMO_TOTP_FILE", seedFile("admin1 MFRGGZDFMZTWQ2LK\n"));
    expect(() => totpSeed("nmarti")).toThrow(
      "KNOTS_DEMO_TOTP_FILE has no one-time code seed for nmarti",
    );
  });
});
