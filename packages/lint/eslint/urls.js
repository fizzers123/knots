import { ruleMessage } from "./paths.js";

export const NO_ABSOLUTE_URLS = {
  id: "VL-3",
  title: "An absolute URL in the web app",
  fix:
    "Call the API through @vibesoar/contracts-ts and serve every asset from the app's own " +
    "origin (bundled by Vite, a relative path such as `/assets/…`); a URL of another system " +
    "is configuration of a connector on the server, never a literal in the web app.",
  example: "apps/web/src/shell/auth.ts",
};

const ABSOLUTE = /(?:^|[^\w+.-])(?:https?|wss?):\/\/[^\s/"'`<>{}$]/i;
const PROTOCOL_RELATIVE = /^\/\/[\w-]+(?:\.[\w-]+)+/;

export const absoluteUrl = (text) => ABSOLUTE.test(text) || PROTOCOL_RELATIVE.test(text);

export const noAbsoluteUrls = {
  meta: {
    type: "problem",
    docs: {
      description: "VL-3: no absolute URL in the web app (NFR-01)",
      repositoryRule: NO_ABSOLUTE_URLS,
    },
    schema: [],
  },
  create(context) {
    const report = (node) =>
      context.report({
        node,
        message: ruleMessage(
          NO_ABSOLUTE_URLS,
          "an absolute URL in the web app, which would call or load from another origin",
        ),
      });
    return {
      Literal(node) {
        if (typeof node.value === "string" && absoluteUrl(node.value)) {
          report(node);
        }
      },
      TemplateElement(node) {
        if (absoluteUrl(node.value.cooked ?? node.value.raw)) {
          report(node);
        }
      },
    };
  },
};
