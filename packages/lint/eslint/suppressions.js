import { repositoryPath } from "./paths.js";
import { inScope, VL_1 } from "./no-comments.js";

/**
 * AN-077: an `eslint-disable` that names no rule silences every rule, so a new finding of any
 * rule passes unseen. It is refused whatever the file's baseline allows. A bare
 * `eslint-disable-line` or file-wide `eslint-disable` also silences this very report, so
 * `make lint` runs ESLint through `lint.mjs`, which counts such a suppressed report as a finding.
 */
export const UNNAMED_DIRECTIVE = /^\s*eslint-disable(?:-next-line|-line)?(?:\s+--[\s\S]*)?\s*$/;

export const UNNAMED_MESSAGE =
  "VL-1 an `eslint-disable` that names no rule silences every rule, whatever the baseline " +
  "allows; name the rule it is for and why (`// eslint-disable-next-line <rule> -- <reason>`), " +
  "and never add a suppression to make a finding pass, follow the finding's fix instead. " +
  `${VL_1.fix} Example: ${VL_1.example}`;

export const namedSuppressions = {
  meta: {
    type: "problem",
    docs: {
      description: "VL-1: an inline suppression names the rule it silences (AN-077)",
      repositoryRule: VL_1,
    },
    schema: [],
  },
  create(context) {
    const path = repositoryPath(context.filename);
    if (path === null || !inScope(path)) {
      return {};
    }
    return {
      Program() {
        for (const comment of context.sourceCode.getAllComments()) {
          if (UNNAMED_DIRECTIVE.test(comment.value)) {
            context.report({ loc: comment.loc, message: UNNAMED_MESSAGE });
          }
        }
      },
    };
  },
};
