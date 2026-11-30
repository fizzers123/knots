import { ESLint } from "eslint";
import globals from "globals";
import { readFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * AN-092: the globals a file outside the web app reads come from `eslint.config.js`, never
 * from an ESLint `global` or `globals` directive in the file. The request comes on stdin as
 * `{mode, paths, cases}`: `repository` lints every file ESLint lints, and `planted` lints the
 * given cases, with one probe rule that finds such a directive among the inline config
 * comments ESLint itself reads; `globals` prints the globals the config gives each path;
 * `lint` lints the paths with every rule.
 */
const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const PROBE = "an092";
const DIRECTIVE_RULE = `${PROBE}/no-global-directive`;
const GLOBAL_DIRECTIVE = /^\s*globals?(?:\s|$)/u;

const noGlobalDirective = {
  meta: { type: "problem", schema: [] },
  create(context) {
    return {
      Program() {
        for (const comment of context.sourceCode.getInlineConfigNodes()) {
          if (GLOBAL_DIRECTIVE.test(comment.value)) {
            context.report({ loc: comment.loc, message: "a global directive" });
          }
        }
      },
    };
  },
};

const repositoryPath = (filePath) => relative(REPOSITORY, filePath).split(sep).join("/");

const directivesOf = (results) =>
  results.map((result) => ({
    path: repositoryPath(result.filePath),
    fatal: result.messages.filter(({ fatal }) => fatal).length,
    lines: result.messages
      .filter(({ ruleId }) => ruleId === DIRECTIVE_RULE)
      .map(({ line }) => line),
  }));

const directiveProbe = () =>
  new ESLint({
    cwd: REPOSITORY,
    overrideConfig: {
      plugins: { [PROBE]: { rules: { "no-global-directive": noGlobalDirective } } },
      rules: { [DIRECTIVE_RULE]: "error" },
    },
    ruleFilter: ({ ruleId }) => ruleId === DIRECTIVE_RULE,
  });

async function repository() {
  return directivesOf(await directiveProbe().lintFiles(["."]));
}

async function planted({ cases }) {
  const eslint = directiveProbe();
  const results = [];
  for (const { path, code } of cases) {
    results.push(...(await eslint.lintText(code, { filePath: resolve(REPOSITORY, path) })));
  }
  return directivesOf(results);
}

async function configuredGlobals({ paths }) {
  const eslint = new ESLint({ cwd: REPOSITORY });
  const byPath = {};
  for (const path of paths) {
    const config = await eslint.calculateConfigForFile(resolve(REPOSITORY, path));
    byPath[path] = Object.keys(config?.languageOptions?.globals ?? {}).sort();
  }
  return {
    paths: byPath,
    browser: Object.keys(globals.browser).sort(),
    node: Object.keys(globals.node).sort(),
  };
}

async function lint({ paths }) {
  const eslint = new ESLint({ cwd: REPOSITORY });
  const results = await eslint.lintFiles(paths);
  return results.map((result) => ({
    path: repositoryPath(result.filePath),
    messages: result.messages.map(({ ruleId, line, message }) => ({ ruleId, line, message })),
  }));
}

const MODES = { repository, planted, globals: configuredGlobals, lint };
const request = JSON.parse(readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(await MODES[request.mode](request)));
