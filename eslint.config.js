import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import tseslint from "typescript-eslint";

import { gitIgnored } from "./packages/lint/eslint/ignored.js";
import repositoryLint, {
  ABSOLUTE_URLS_RULE,
  CONTRACT_RULE,
  NAMED_SUPPRESSIONS_RULE,
  RULE as NO_COMMENTS,
  SANITIZED_HTML_RULE,
  UI_STRINGS_RULE,
} from "./packages/lint/eslint/plugin.js";

const E2E_REPORT_AND_TRACES = "reports/**";
const WEB_APP = "apps/web/src/**/*.{ts,tsx}";
const WEB_TESTS_AND_MOCK_WORLD = ["**/*.test.{ts,tsx}", "**/test/**", "**/devHandlers.ts"];
const SEMGREP_SKIPS_TESTS = ["**/*.test.{ts,tsx}", "**/test/**", "**/tests/**"];
const NODE_SCRIPTS = [
  "*.js",
  "packages/lint/eslint/*.{js,mjs}",
  "packages/lint/tests/*.mjs",
  "scripts/**/*.mjs",
];
const KEYCLOAK_THEME_SCRIPTS = ["infra/keycloak/themes/**/*.js"];
const REPOSITORY = dirname(fileURLToPath(import.meta.url));

export const OWN_IGNORES = [
  "**/dist/**",
  "**/node_modules/**",
  ".venv/**",
  "vendor/**",
  ".worktrees/**",
  E2E_REPORT_AND_TRACES,
];
export const GIT_IGNORED = gitIgnored(REPOSITORY);

export default tseslint.config(
  {
    ignores: [...OWN_IGNORES, ...GIT_IGNORED],
  },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    plugins: { knots: repositoryLint },
  },
  {
    files: ["**/*.{ts,tsx,js,mjs,cjs}"],
    rules: { [NO_COMMENTS]: "error", [NAMED_SUPPRESSIONS_RULE]: "error" },
  },
  {
    files: [WEB_APP],
    ignores: WEB_TESTS_AND_MOCK_WORLD,
    rules: {
      [UI_STRINGS_RULE]: "error",
      [ABSOLUTE_URLS_RULE]: "error",
      [CONTRACT_RULE]: "error",
    },
  },
  {
    files: ["**/*.{ts,tsx}"],
    ignores: SEMGREP_SKIPS_TESTS,
    rules: { [SANITIZED_HTML_RULE]: "error" },
  },
  {
    files: ["**/*.{ts,tsx}"],
    plugins: { "react-hooks": reactHooks },
    languageOptions: { globals: { ...globals.browser } },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/ban-ts-comment": ["error", { "ts-ignore": true, "ts-nocheck": true }],
    },
  },
  {
    files: NODE_SCRIPTS,
    languageOptions: { globals: { ...globals.node } },
  },
  {
    files: KEYCLOAK_THEME_SCRIPTS,
    languageOptions: { globals: { ...globals.browser } },
  },
);
