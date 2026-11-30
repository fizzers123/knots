import { relative, sep } from "node:path";

import { NAMED_SUPPRESSIONS_RULE } from "./plugin.js";

/**
 * AN-077: the ESLint findings in the shape of `vs-repo-lint`'s block. The repository rules
 * (`meta.docs.repositoryRule`) are grouped by rule id, each group with its title, fix and
 * example once and then one `path:line` line per finding; every other rule is grouped by its
 * name. Below come the suppressed findings per rule and the summary line.
 */
export const TOOL = "eslint";
const INDENT = "  ";
const SEVERITY = "blocking";
const UNNAMED_RULE = "eslint";
const PARSE_ERROR = "parse error";
const SEVERITY_NAMES = { 1: "warning", 2: "error" };

const plural = (count, noun) => `${count} ${noun}${count === 1 ? "" : "s"}`;

const repositoryRuleOf = (rulesMeta, ruleId) =>
  ruleId === null ? null : (rulesMeta?.[ruleId]?.docs?.repositoryRule ?? null);

const ruleNumber = (id) => Number(id.split("-")[1]);

const byLocation = (first, second) =>
  first.path.localeCompare(second.path) || first.line - second.line || first.column - second.column;

export const findingText = (rule, message) => {
  const prefix = `${rule.id} `;
  const suffix = `. ${rule.fix} Example: ${rule.example}`;
  if (message.startsWith(prefix) && message.endsWith(suffix)) {
    return message.slice(prefix.length, message.length - suffix.length);
  }
  return message;
};

const pathOf = (cwd, filePath) => relative(cwd, filePath).split(sep).join("/");

const added = (groups, key, start, entry) => {
  const group = groups.get(key) ?? start();
  group.entries.push(entry);
  groups.set(key, group);
};

const suppressionLine = (suppressed) => {
  if (suppressed.size === 0) {
    return "suppressed findings: none";
  }
  const ranked = [...suppressed].sort(
    ([firstRule, first], [secondRule, second]) =>
      second - first || firstRule.localeCompare(secondRule),
  );
  const listed = ranked.map(([rule, count]) => `${rule} ${count}`).join(", ");
  const total = ranked.reduce((sum, [, count]) => sum + count, 0);
  return `suppressed findings: ${listed} (${total} in ${plural(suppressed.size, "rule")})`;
};

export const reportLines = (results, rulesMeta, cwd) => {
  const repository = new Map();
  const others = new Map();
  const suppressed = new Map();
  let total = 0;
  for (const result of results) {
    const path = pathOf(cwd, result.filePath);
    for (const message of result.messages) {
      total += 1;
      const entry = { path, line: message.line ?? 0, column: message.column ?? 0, message };
      const rule = repositoryRuleOf(rulesMeta, message.ruleId);
      if (rule === null) {
        const name = message.ruleId ?? (message.fatal ? PARSE_ERROR : UNNAMED_RULE);
        added(others, name, () => ({ entries: [] }), entry);
      } else {
        added(repository, rule.id, () => ({ rule, entries: [] }), entry);
      }
    }
    for (const message of result.suppressedMessages ?? []) {
      const name = message.ruleId ?? UNNAMED_RULE;
      suppressed.set(name, (suppressed.get(name) ?? 0) + 1);
    }
  }
  const lines = [];
  for (const [, { rule, entries }] of [...repository].sort(
    ([first], [second]) => ruleNumber(first) - ruleNumber(second),
  )) {
    lines.push(`${rule.id} ${rule.title} (${SEVERITY}): ${plural(entries.length, "finding")}`);
    lines.push(`${INDENT}fix: ${rule.fix}`, `${INDENT}example: ${rule.example}`);
    for (const { path, line, message } of entries.sort(byLocation)) {
      lines.push(`${INDENT}${path}:${line} ${findingText(rule, message.message)}`);
    }
  }
  for (const [name, { entries }] of [...others].sort(([first], [second]) =>
    first.localeCompare(second),
  )) {
    lines.push(`${name}: ${plural(entries.length, "finding")}`);
    for (const { path, line, column, message } of entries.sort(byLocation)) {
      const severity = SEVERITY_NAMES[message.severity] ?? SEVERITY_NAMES[2];
      lines.push(`${INDENT}${path}:${line}:${column} ${severity} ${message.message}`);
    }
  }
  lines.push(suppressionLine(suppressed));
  const groups = repository.size + others.size;
  lines.push(
    total === 0
      ? `${TOOL}: no findings`
      : `${TOOL}: ${plural(total, "finding")} in ${plural(groups, "rule")}`,
  );
  return lines;
};

const withoutSuppressions = (message) => {
  const restored = { ...message };
  delete restored.suppressions;
  return restored;
};

/**
 * A bare `eslint-disable-line` or file-wide `eslint-disable` silences the very report that
 * refuses it; such a suppressed report is a finding again.
 */
export const withRefusedSuppressions = (results) =>
  results.map((result) => {
    const refused = (result.suppressedMessages ?? []).filter(
      ({ ruleId }) => ruleId === NAMED_SUPPRESSIONS_RULE,
    );
    if (refused.length === 0) {
      return result;
    }
    const restored = refused.map(withoutSuppressions);
    return {
      ...result,
      messages: [...result.messages, ...restored].sort(
        (first, second) => first.line - second.line || first.column - second.column,
      ),
      suppressedMessages: result.suppressedMessages.filter(
        ({ ruleId }) => ruleId !== NAMED_SUPPRESSIONS_RULE,
      ),
      errorCount: result.errorCount + refused.length,
    };
  });

export default (results, context) =>
  `${reportLines(results, context.rulesMeta, context.cwd).join("\n")}\n`;
