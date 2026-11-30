import { ESLint } from "eslint";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { RULE } from "./plugin.js";

const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

const eslint = new ESLint({
  cwd: REPOSITORY,
  overrideConfig: { rules: { [RULE]: ["error", { baseline: false }] } },
  ruleFilter: ({ ruleId }) => ruleId === RULE,
});
const counts = {};
for (const result of await eslint.lintFiles(["."])) {
  const path = relative(REPOSITORY, result.filePath).split(sep).join("/");
  for (const message of result.messages.filter(({ ruleId }) => ruleId === RULE)) {
    counts[path] = (counts[path] ?? 0) + (message.endLine ?? message.line) - message.line + 1;
  }
}
process.stdout.write(JSON.stringify(counts));
