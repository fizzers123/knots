import { execFileSync } from "node:child_process";

/**
 * AN-077: ESLint ignores what git ignores, so a scratch script under `var/` or another ignored
 * folder never fails `make lint`. Read once when the config loads; without git (no binary, no
 * repository) the list is empty and the config keeps its own ignores. Tracked files are never
 * in the list: `--others` names only files git does not track.
 */
const GIT_IGNORED = [
  "ls-files",
  "--others",
  "--ignored",
  "--exclude-standard",
  "--directory",
  "-z",
];
const GLOB_SPECIAL = /[\\*?[\]{}()!+@]/g;

const asPattern = (path) => {
  const escaped = path.replace(GLOB_SPECIAL, (special) => `\\${special}`);
  return escaped.endsWith("/") ? `${escaped}**` : escaped;
};

export const gitIgnored = (root) => {
  try {
    const listed = execFileSync("git", GIT_IGNORED, {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 64 * 1024 * 1024,
    });
    return listed
      .split("\0")
      .filter((path) => path !== "")
      .map(asPattern);
  } catch {
    return [];
  }
};
