import {
  ADHOC_PHRASES,
  ADHOC_TAGS,
  EXTERNAL_SOURCE,
  WORKAROUND_SOURCE,
} from "../eslint/no-comments.js";

process.stdout.write(
  JSON.stringify({
    workaround: WORKAROUND_SOURCE,
    external: EXTERNAL_SOURCE,
    tags: ADHOC_TAGS,
    phrases: ADHOC_PHRASES,
  }),
);
