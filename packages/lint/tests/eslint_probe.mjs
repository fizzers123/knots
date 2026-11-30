import { ESLint } from "eslint";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { RULE } from "../eslint/plugin.js";

const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

const cases = JSON.parse(readFileSync(0, "utf8"));
const linters = new Map();
const build = (baselineFiles) =>
  new ESLint({
    cwd: REPOSITORY,
    ruleFilter: ({ ruleId }) => ruleId === RULE,
    ...(baselineFiles === undefined
      ? {}
      : { overrideConfig: { rules: { [RULE]: ["error", { baselineFiles }] } } }),
  });
const linter = (baselineFiles) => {
  const key = JSON.stringify(baselineFiles ?? null);
  if (!linters.has(key)) {
    linters.set(key, build(baselineFiles));
  }
  return linters.get(key);
};
const answers = [];
for (const { path, code, baselineFiles } of cases) {
  const eslint = linter(baselineFiles);
  const [result] = await eslint.lintText(code, { filePath: resolve(REPOSITORY, path) });
  answers.push({
    path,
    fatal: result.messages.filter(({ fatal }) => fatal).length,
    findings: result.messages
      .filter(({ ruleId }) => ruleId === RULE)
      .map(({ line, endLine, message }) => ({ line, endLine: endLine ?? line, message })),
  });
}
process.stdout.write(JSON.stringify(answers));
