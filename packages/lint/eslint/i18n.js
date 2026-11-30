import { ruleMessage, stringValue } from "./paths.js";

export const UI_STRINGS = {
  id: "VL-2",
  title: "A UI string outside the i18n catalog",
  fix:
    "Put the text in the i18n catalog (apps/web/src/i18n/catalog/en.ts) under a key of " +
    'your area and render it with `const t = useT();` and `{t("<area>.<key>")}`, also in ' +
    '`aria-label={t("…")}`, `title`, `placeholder` and `alt`; values go in as parameters, ' +
    '`t("<key>", { count })`.',
  example: "apps/web/src/findings/FindingPanel.tsx",
};

export const TEXT_ATTRIBUTES = [
  "title",
  "placeholder",
  "alt",
  "aria-label",
  "aria-description",
  "aria-roledescription",
  "aria-placeholder",
  "aria-valuetext",
  "aria-braillelabel",
  "aria-brailleroledescription",
];

const LETTER = /\p{L}/u;

const isText = (value) => value !== null && LETTER.test(value);

const results = (expression) => {
  if (expression?.type === "ConditionalExpression") {
    return [...results(expression.consequent), ...results(expression.alternate)];
  }
  if (expression?.type === "LogicalExpression") {
    return [...results(expression.left), ...results(expression.right)];
  }
  return expression ? [expression] : [];
};

const literalTexts = (expression) =>
  results(expression).filter((node) => isText(stringValue(node)));

const attributeName = (attribute) =>
  attribute.name.type === "JSXIdentifier" ? attribute.name.name : null;

export const uiStrings = {
  meta: {
    type: "problem",
    docs: {
      description: "VL-2: UI text goes through the i18n catalog",
      repositoryRule: UI_STRINGS,
    },
    schema: [],
  },
  create(context) {
    const report = (node, what) => context.report({ node, message: ruleMessage(UI_STRINGS, what) });
    const inChildren = (node) => {
      for (const literal of literalTexts(node.expression)) {
        report(literal, "a literal string rendered as JSX text, outside the i18n catalog");
      }
    };
    return {
      JSXText(node) {
        if (isText(node.value)) {
          report(node, "literal JSX text, outside the i18n catalog");
        }
      },
      "JSXElement > JSXExpressionContainer": inChildren,
      "JSXFragment > JSXExpressionContainer": inChildren,
      JSXAttribute(node) {
        const name = attributeName(node);
        if (name === null || !TEXT_ATTRIBUTES.includes(name) || node.value === null) {
          return;
        }
        const found =
          node.value.type === "JSXExpressionContainer"
            ? literalTexts(node.value.expression)
            : literalTexts(node.value);
        for (const literal of found) {
          report(literal, `a literal string in \`${name}\`, outside the i18n catalog`);
        }
      },
    };
  },
};
