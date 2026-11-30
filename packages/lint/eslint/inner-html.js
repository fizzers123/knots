import { repositoryPath, ruleMessage } from "./paths.js";

export const SANITIZED_HTML = {
  id: "VL-10",
  title: "SQL built from strings, TLS verification off, or HTML outside the sanitizer",
  fix:
    "Render text, or reuse `MarkdownHtml`, the one component that assigns HTML after its " +
    "DOMPurify pass; the same check is the Semgrep rule " +
    "`vibesoar-inner-html-outside-the-sanitizing-component` in CI.",
  example: "apps/web/src/activity/MarkdownHtml.tsx",
};

export const SANITIZING_COMPONENT = "apps/web/src/activity/MarkdownHtml.tsx";
const HTML_PROPERTIES = ["innerHTML", "outerHTML"];

const propertyName = (node) =>
  node.type === "MemberExpression" && !node.computed && node.property.type === "Identifier"
    ? node.property.name
    : null;

export const sanitizedHtml = {
  meta: {
    type: "problem",
    docs: {
      description: "VL-10: HTML is assigned only in the sanitizing component",
      repositoryRule: SANITIZED_HTML,
    },
    schema: [],
  },
  create(context) {
    if (repositoryPath(context.filename) === SANITIZING_COMPONENT) {
      return {};
    }
    const report = (node, what) =>
      context.report({ node, message: ruleMessage(SANITIZED_HTML, what) });
    return {
      JSXAttribute(node) {
        if (node.name.type === "JSXIdentifier" && node.name.name === "dangerouslySetInnerHTML") {
          report(node, "`dangerouslySetInnerHTML` outside the sanitizing component");
        }
      },
      AssignmentExpression(node) {
        const name = propertyName(node.left);
        if (name !== null && HTML_PROPERTIES.includes(name)) {
          report(node, `an assignment to \`${name}\` outside the sanitizing component`);
        }
      },
      CallExpression(node) {
        if (propertyName(node.callee) === "insertAdjacentHTML") {
          report(node, "`insertAdjacentHTML` outside the sanitizing component");
        }
      },
    };
  },
};
