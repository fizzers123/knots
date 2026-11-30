import { throughTheContract } from "./api-boundary.js";
import { uiStrings } from "./i18n.js";
import { sanitizedHtml } from "./inner-html.js";
import { noComments } from "./no-comments.js";
import { namedSuppressions } from "./suppressions.js";
import { noAbsoluteUrls } from "./urls.js";

export const RULE = "knots/vl-1-no-comments";
export const NAMED_SUPPRESSIONS_RULE = "knots/vl-1-named-suppressions";
export const UI_STRINGS_RULE = "knots/vl-2-ui-strings";
export const ABSOLUTE_URLS_RULE = "knots/vl-3-no-absolute-urls";
export const CONTRACT_RULE = "knots/vl-6-through-the-contract";
export const SANITIZED_HTML_RULE = "knots/vl-10-sanitized-html";

export default {
  meta: { name: "knots-repository-lint" },
  rules: {
    "vl-1-no-comments": noComments,
    "vl-1-named-suppressions": namedSuppressions,
    "vl-2-ui-strings": uiStrings,
    "vl-3-no-absolute-urls": noAbsoluteUrls,
    "vl-6-through-the-contract": throughTheContract,
    "vl-10-sanitized-html": sanitizedHtml,
  },
};
