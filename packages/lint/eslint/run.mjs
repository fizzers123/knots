import { ESLint } from "eslint";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { reportLines, withRefusedSuppressions } from "./report.mjs";

/**
 * `make ts-lint`'s ESLint (AN-077): `eslint .` through the repository's config, printed by
 * `report.mjs`, with a refused suppression that silenced its own report counted again.
 * Exit 0 clean (warnings alone), 1 with an error, 2 when ESLint cannot run.
 */
const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const EXIT_FINDINGS = 1;
const EXIT_TOOL = 2;

try {
  const eslint = new ESLint({ cwd: REPOSITORY });
  const results = withRefusedSuppressions(await eslint.lintFiles(["."]));
  const lines = reportLines(results, eslint.getRulesMetaForResults(results), REPOSITORY);
  process.stdout.write(`${lines.join("\n")}\n`);
  process.exitCode = results.some(({ errorCount }) => errorCount > 0) ? EXIT_FINDINGS : 0;
} catch (error) {
  process.stderr.write(`eslint: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = EXIT_TOOL;
}
