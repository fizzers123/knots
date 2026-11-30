import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

export const repositoryPath = (filename) => {
  const path = relative(REPOSITORY, filename).split(sep).join("/");
  return path.startsWith("..") ? null : path;
};

export const ruleMessage = (rule, what) =>
  `${rule.id} ${what}. ${rule.fix} Example: ${rule.example}`;

export const stringValue = (node) => {
  if (node?.type === "Literal" && typeof node.value === "string") {
    return node.value;
  }
  if (node?.type === "TemplateLiteral" && node.expressions.length === 0) {
    return node.quasis[0].value.cooked ?? null;
  }
  return null;
};
