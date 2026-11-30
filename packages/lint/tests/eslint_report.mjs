import { ESLint } from "eslint";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { GIT_IGNORED, OWN_IGNORES } from "../../../eslint.config.js";
import { gitIgnored } from "../eslint/ignored.js";
import { NAMED_SUPPRESSIONS_RULE } from "../eslint/plugin.js";
import { reportLines, withRefusedSuppressions } from "../eslint/report.mjs";

const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const LINTED = /\.(?:ts|tsx|js|mjs|cjs)$/;
const input = () => JSON.parse(readFileSync(0, "utf8"));

const suppressions = async () => {
  const eslint = new ESLint({ cwd: REPOSITORY });
  const answers = [];
  for (const { path, code } of input()) {
    const linted = await eslint.lintText(code, { filePath: resolve(REPOSITORY, path) });
    const [result] = withRefusedSuppressions(linted);
    answers.push({
      path,
      fatal: result.messages.filter(({ fatal }) => fatal).length,
      errorCount: result.errorCount,
      plainEslint: linted[0].messages.filter(({ ruleId }) => ruleId === NAMED_SUPPRESSIONS_RULE)
        .length,
      lines: result.messages
        .filter(({ ruleId }) => ruleId === NAMED_SUPPRESSIONS_RULE)
        .map(({ line }) => line),
    });
  }
  return answers;
};

const report = () => {
  const { results, rulesMeta, cwd } = input();
  return reportLines(results, rulesMeta, cwd);
};

const trackedLintedFiles = () =>
  execFileSync("git", ["ls-files", "-z"], { cwd: REPOSITORY, encoding: "utf8" })
    .split("\0")
    .filter((path) => LINTED.test(path));

const ignores = async () => {
  const real = new ESLint({ cwd: REPOSITORY });
  const today = new ESLint({
    cwd: REPOSITORY,
    overrideConfigFile: true,
    overrideConfig: [{ ignores: OWN_IGNORES }, { files: ["**/*.{ts,tsx,js,mjs,cjs}"] }],
  });
  const changed = [];
  const files = trackedLintedFiles();
  for (const path of files) {
    const absolute = resolve(REPOSITORY, path);
    if ((await real.isPathIgnored(absolute)) !== (await today.isPathIgnored(absolute))) {
      changed.push(path);
    }
  }
  return { checked: files.length, changed, gitIgnored: GIT_IGNORED.length };
};

const modes = {
  suppressions,
  report,
  ignores,
  "git-ignored": () => gitIgnored(process.argv[3]),
};

process.stdout.write(JSON.stringify(await modes[process.argv[2]]()));
