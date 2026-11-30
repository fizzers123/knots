import { ESLint } from "eslint";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { ALLOWED_API_PATHS, THROUGH_THE_CONTRACT } from "../eslint/api-boundary.js";
import { TEXT_ATTRIBUTES, UI_STRINGS } from "../eslint/i18n.js";
import { SANITIZED_HTML, SANITIZING_COMPONENT } from "../eslint/inner-html.js";
import { NO_ABSOLUTE_URLS } from "../eslint/urls.js";

const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

if (process.argv[2] === "constants") {
  process.stdout.write(
    JSON.stringify({
      rules: [UI_STRINGS, NO_ABSOLUTE_URLS, THROUGH_THE_CONTRACT, SANITIZED_HTML],
      allowedApiPaths: ALLOWED_API_PATHS,
      textAttributes: TEXT_ATTRIBUTES,
      sanitizingComponent: SANITIZING_COMPONENT,
    }),
  );
} else {
  const cases = JSON.parse(readFileSync(0, "utf8"));
  const eslint = new ESLint({ cwd: REPOSITORY });
  const answers = [];
  for (const { path, code, rule } of cases) {
    const [result] = await eslint.lintText(code, { filePath: resolve(REPOSITORY, path) });
    answers.push({
      path,
      fatal: result.messages.filter(({ fatal }) => fatal).length,
      findings: result.messages
        .filter(({ ruleId }) => ruleId === rule)
        .map(({ line, message }) => ({ line, message })),
    });
  }
  process.stdout.write(JSON.stringify(answers));
}
