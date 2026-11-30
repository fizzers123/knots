import { repositoryPath, ruleMessage, stringValue } from "./paths.js";

export const THROUGH_THE_CONTRACT = {
  id: "VL-6",
  title: "The web app talks to the API around contracts-ts",
  fix:
    "Call the generated client of @vibesoar/contracts-ts (its hooks and functions, and " +
    "`get<Operation>Url(...)` for a link), imported from the package root; a new endpoint " +
    "goes into packages/contracts first and is generated.",
  example: "apps/web/src/activity/attachments.ts",
};

export const CONTRACTS_PACKAGE = "@vibesoar/contracts-ts";
export const ALLOWED_API_PATHS = {
  "apps/web/src/shell/auth.ts": ["/api/v1/auth/login", "/api/v1/auth/", "/api/v1/auth/step-up"],
  "apps/web/src/shell/signOut.ts": ["/api/v1/auth/logout"],
};
const HTTP_LIBRARIES = [
  "axios",
  "ky",
  "ofetch",
  "node-fetch",
  "cross-fetch",
  "isomorphic-fetch",
  "superagent",
  "redaxios",
  "wretch",
];
const NETWORK_CONSTRUCTORS = ["XMLHttpRequest", "EventSource", "WebSocket"];
const GLOBALS = ["window", "globalThis", "self"];
const API_PATH = /^\/api(?:\/|$)/;

const bareName = (node) => {
  if (node.type === "Identifier") {
    return node.name;
  }
  if (
    node.type === "MemberExpression" &&
    !node.computed &&
    node.object.type === "Identifier" &&
    GLOBALS.includes(node.object.name) &&
    node.property.type === "Identifier"
  ) {
    return node.property.name;
  }
  return null;
};

const isBeacon = (callee) =>
  callee.type === "MemberExpression" &&
  !callee.computed &&
  callee.property.type === "Identifier" &&
  callee.property.name === "sendBeacon";

const isHttpLibrary = (source) =>
  HTTP_LIBRARIES.some((name) => source === name || source.startsWith(`${name}/`));

const isDeepContractImport = (source) =>
  source.startsWith(`${CONTRACTS_PACKAGE}/`) || /(?:^|\/)contracts-ts\//.test(source);

export const throughTheContract = {
  meta: {
    type: "problem",
    docs: {
      description: "VL-6: the web app talks to the API only through contracts-ts",
      repositoryRule: THROUGH_THE_CONTRACT,
    },
    schema: [],
  },
  create(context) {
    const path = repositoryPath(context.filename);
    const allowed = (path !== null && ALLOWED_API_PATHS[path]) || [];
    const report = (node, what) =>
      context.report({ node, message: ruleMessage(THROUGH_THE_CONTRACT, what) });
    const checkSource = (node) => {
      const source = node.source ? stringValue(node.source) : null;
      if (source === null) {
        return;
      }
      if (isHttpLibrary(source)) {
        report(node, `an HTTP library (\`${source}\`) beside the generated client`);
      } else if (isDeepContractImport(source)) {
        report(node, `a deep import into contracts-ts (\`${source}\`) instead of its root`);
      }
    };
    const checkPath = (node, text) => {
      if (text !== null && API_PATH.test(text) && !allowed.includes(text)) {
        report(node, "an API path written by hand instead of the generated client");
      }
    };
    return {
      ImportDeclaration: checkSource,
      ImportExpression: checkSource,
      ExportNamedDeclaration: checkSource,
      ExportAllDeclaration: checkSource,
      CallExpression(node) {
        if (bareName(node.callee) === "fetch") {
          report(node, "a direct `fetch` call");
        } else if (isBeacon(node.callee)) {
          report(node, "a direct `sendBeacon` call");
        }
      },
      NewExpression(node) {
        const name = bareName(node.callee);
        if (name !== null && NETWORK_CONSTRUCTORS.includes(name)) {
          report(node, `a direct \`${name}\``);
        }
      },
      Literal(node) {
        if (typeof node.value === "string") {
          checkPath(node, node.value);
        }
      },
      TemplateLiteral(node) {
        checkPath(node, node.quasis[0].value.cooked ?? null);
      },
    };
  },
};
