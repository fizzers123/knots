import { afterEach, describe, expect, it, vi } from "vitest";

import { pushCommand } from "./content";

const ENV_FILE = "infra/homelab/.env.homelab";
const TAIL = [
  "--profile",
  "full",
  "run",
  "--rm",
  "-T",
  "-e",
  "KNOTS_CONTENT_FETCH",
  "content-repo",
];

/**
 * AN-067: the push into the stack's content repository when `DEMO_CONTENT_PUSH` is not set.
 * `DEMO_COMPOSE_OVERLAY` is a list separated by ":" as in `COMPOSE_FILE` (the homelab passes
 * its own overlay and the connector overlays in force): one `-f` each, as
 * `scripts/demo_reset.sh` builds it.
 */
function fallback(overlay: string | undefined): string[] {
  vi.stubEnv("DEMO_CONTENT_PUSH", undefined);
  vi.stubEnv("DEMO_ENV_FILE", ENV_FILE);
  vi.stubEnv("DEMO_COMPOSE_OVERLAY", overlay);
  return pushCommand();
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("pushCommand", () => {
  it("passes each overlay of the list as its own -f", () => {
    const overlays = [
      "infra/homelab/docker-compose.homelab.yml",
      "infra/homelab/docker-compose.homelab-egress-denied.yml",
      "infra/homelab/docker-compose.homelab-connector-ca.yml",
    ];
    expect(fallback(overlays.join(":"))).toEqual([
      "docker",
      "compose",
      "-f",
      "infra/docker-compose.yml",
      "-f",
      overlays[0],
      "-f",
      overlays[1],
      "-f",
      overlays[2],
      "--env-file",
      ENV_FILE,
      ...TAIL,
    ]);
  });

  it("passes one overlay as one -f", () => {
    expect(fallback("e2e/stack/docker-compose.isolated.yml")).toEqual([
      "docker",
      "compose",
      "-f",
      "infra/docker-compose.yml",
      "-f",
      "e2e/stack/docker-compose.isolated.yml",
      "--env-file",
      ENV_FILE,
      ...TAIL,
    ]);
  });

  it("passes no overlay for an empty or unset list, and skips empty parts", () => {
    const none = ["docker", "compose", "-f", "infra/docker-compose.yml", "--env-file", ENV_FILE];
    expect(fallback(undefined)).toEqual([...none, ...TAIL]);
    expect(fallback("")).toEqual([...none, ...TAIL]);
    expect(fallback(":a.yml::")).toEqual([
      "docker",
      "compose",
      "-f",
      "infra/docker-compose.yml",
      "-f",
      "a.yml",
      "--env-file",
      ENV_FILE,
      ...TAIL,
    ]);
  });

  it("takes DEMO_CONTENT_PUSH when it is set, and nothing when it is empty", () => {
    vi.stubEnv("DEMO_COMPOSE_OVERLAY", "a.yml:b.yml");
    vi.stubEnv("DEMO_CONTENT_PUSH", "docker compose -f x.yml run content-repo");
    expect(pushCommand()).toEqual(["docker", "compose", "-f", "x.yml", "run", "content-repo"]);
    vi.stubEnv("DEMO_CONTENT_PUSH", " ");
    expect(pushCommand()).toEqual([]);
  });
});
