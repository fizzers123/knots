import { readFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const LINT_PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPOSITORY = resolve(LINT_PACKAGE, "..", "..");
const ANY_SEGMENT = "*";

const readJson = (path) => JSON.parse(readFileSync(resolve(LINT_PACKAGE, path), "utf8"));
const SCOPE = readJson("scope.json");
const BASELINE = readJson("baseline/comments.json").files;

export const WORKAROUND_SOURCE = String.raw`# WORKAROUND\([^()\s]+\): \S.*`;
export const EXTERNAL_SOURCE = String.raw`# EXTERNAL\([^()\s][^()]*\): \S.*`;
export const ADHOC_TAGS = ["TODO", "FIXME", "HACK", "XXX"];
export const ADHOC_PHRASES = ["for now", "temporary"];
const NOTE_FORMS = [WORKAROUND_SOURCE, EXTERNAL_SOURCE].map(
  (source) => new RegExp(`^(?:${source})$`),
);
const word = (text, flags) => new RegExp(String.raw`\b${text}\b`, flags);
const RULE_NAMES = String.raw`[\w@/-]+(?:, ?[\w@/-]+)*`;
const REASON = String.raw` -- \S`;
const PRAGMAS = [
  new RegExp(String.raw`^ eslint-disable(?:-next-line|-line)? ${RULE_NAMES}${REASON}`),
  new RegExp(String.raw`^ eslint-enable(?: ${RULE_NAMES})? ?$`),
  /^ @ts-expect-error:? +\w/,
  new RegExp(String.raw`^ @vitest-environment [\w-]+${REASON}`),
  /^\/ <reference (?:types|path|lib)="[^"]+" \/>$/,
  /^ SPDX-(?:License-Identifier|FileCopyrightText): \S/,
];

export const FIX =
  "Say it in the code: a name that says what the comment said (rename the variable, " +
  "function or class), a function extracted and named for what the block does, or a " +
  "named constant for the value. Only two comments stay: " +
  "`// WORKAROUND(<issue id or upstream link>): <what and until when>` and " +
  "`// EXTERNAL(<system>): <what the external dependency requires>`; a tool pragma " +
  "names its reason (`// eslint-disable-next-line <rule> -- <reason>`). The why (an NFR " +
  "or ADR reference, the security reasoning) goes in a `/** */` doc block before the declaration.";
export const EXAMPLE = "packages/lint/src/vibesoar_lint/tools.py";
export const TITLE = "A comment in the repository's code";
export const VL_1 = { id: "VL-1", title: TITLE, fix: FIX, example: EXAMPLE };

const matches = (pattern, path) => {
  if (!pattern.endsWith("/")) {
    return path === pattern;
  }
  const wanted = pattern.slice(0, -1).split("/");
  const parts = path.split("/");
  return (
    parts.length > wanted.length &&
    wanted.every((want, index) => want === ANY_SEGMENT || want === parts[index])
  );
};

export const inScope = (path) =>
  SCOPE.roots.some((root) => matches(root, path)) &&
  !SCOPE.excluded.some((pattern) => matches(pattern, path));

const repositoryPath = (filename) => {
  const path = relative(REPOSITORY, filename).split(sep).join("/");
  return path.startsWith("..") ? null : path;
};

const lineCount = (comment) => comment.loc.end.line - comment.loc.start.line + 1;

const adHocTag = (text) =>
  ADHOC_TAGS.find((tag) => word(tag).test(text)) ??
  ADHOC_PHRASES.find((phrase) => word(phrase, "i").test(text)) ??
  null;

const asHashComment = (comment) => `#${comment.value}`.trimEnd();

const isAllowed = (comment) => {
  if (comment.type === "Shebang") {
    return true;
  }
  if (adHocTag(comment.value) !== null) {
    return false;
  }
  const text = asHashComment(comment);
  return (
    NOTE_FORMS.some((form) => form.test(text)) ||
    PRAGMAS.some((pragma) => pragma.test(comment.value))
  );
};

const DECLARATIONS = new Set([
  "ExportNamedDeclaration",
  "ExportDefaultDeclaration",
  "FunctionDeclaration",
  "ClassDeclaration",
  "VariableDeclaration",
  "TSInterfaceDeclaration",
  "TSTypeAliasDeclaration",
  "TSEnumDeclaration",
  "TSModuleDeclaration",
  "MethodDefinition",
  "PropertyDefinition",
  "TSAbstractMethodDefinition",
  "TSAbstractPropertyDefinition",
  "TSPropertySignature",
  "TSMethodSignature",
  "TSEnumMember",
]);
const TYPE_ASSERTIONS = new Set(["TSAsExpression", "TSSatisfiesExpression"]);

const isConstInitializer = (expression) => {
  let initializer = expression;
  while (
    TYPE_ASSERTIONS.has(initializer.parent.type) &&
    initializer.parent.expression === initializer
  ) {
    initializer = initializer.parent;
  }
  const declarator = initializer.parent;
  return (
    declarator.type === "VariableDeclarator" &&
    declarator.init === initializer &&
    declarator.parent.kind === "const"
  );
};

const isDeclaration = (node) => {
  if (node.type === "VariableDeclaration") {
    return node.kind === "const" || node.kind === "let";
  }
  if (node.type === "Property") {
    return node.parent.type === "ObjectExpression" && isConstInitializer(node.parent);
  }
  return DECLARATIONS.has(node.type);
};

const startsNextLine = (comment, token) => token.loc.start.line <= comment.loc.end.line + 1;

export const isDocBlock = (sourceCode, comment) => {
  if (comment.type !== "Block" || !comment.value.startsWith("*")) {
    return false;
  }
  const next = sourceCode.getTokenAfter(comment, { includeComments: true });
  if (
    next === null ||
    next.type === "Block" ||
    next.type === "Line" ||
    !startsNextLine(comment, next)
  ) {
    return false;
  }
  for (
    let node = sourceCode.getNodeByRangeIndex(next.range[0]);
    node !== null && node.range[0] === next.range[0];
    node = node.parent
  ) {
    if (isDeclaration(node)) {
      return true;
    }
  }
  return false;
};

export const refusedComments = (sourceCode) =>
  sourceCode
    .getAllComments()
    .filter((comment) => !isAllowed(comment) && !isDocBlock(sourceCode, comment));

const budget = (count, allowed) =>
  `this file has ${count} comment lines and its baseline allows ${allowed}`;

const describe = (comment, count, allowed) => {
  const tag = adHocTag(comment.value);
  const what =
    tag === null
      ? "a comment that is neither a WORKAROUND nor an EXTERNAL note"
      : `an ad-hoc ${tag} note, which is never an allowed form`;
  return `VL-1 ${what}; ${budget(count, allowed)}. ${FIX} Example: ${EXAMPLE}`;
};

export const noComments = {
  meta: {
    type: "suggestion",
    docs: {
      description:
        "VL-1: no comments in the repository's code, except a workaround or an external dependency",
      repositoryRule: VL_1,
    },
    schema: [
      {
        type: "object",
        properties: {
          baseline: { type: "boolean" },
          baselineFiles: {
            type: "object",
            additionalProperties: { type: "integer", minimum: 0 },
          },
        },
        additionalProperties: false,
      },
    ],
  },
  create(context) {
    const path = repositoryPath(context.filename);
    if (path === null || !inScope(path)) {
      return {};
    }
    const useBaseline = context.options[0]?.baseline ?? true;
    const baselineFiles = context.options[0]?.baselineFiles ?? BASELINE;
    return {
      Program() {
        const refused = refusedComments(context.sourceCode);
        const count = refused.reduce((total, comment) => total + lineCount(comment), 0);
        const allowed = useBaseline ? (baselineFiles[path] ?? 0) : 0;
        if (count <= allowed) {
          return;
        }
        for (const comment of refused) {
          context.report({ loc: comment.loc, message: describe(comment, count, allowed) });
        }
      },
    };
  },
};
