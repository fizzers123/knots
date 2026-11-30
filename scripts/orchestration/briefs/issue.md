# <ID>: <the issue's title, as a sentence>

Template (OS-004), one copy per issue, kept untracked beside the wave's common brief as `var/orchestration/briefs/<id>.md`. Fill in the placeholders, keep one of the two "How" variants, and delete this paragraph.

Read `<wave common brief>` first; it holds Owns, contract diffs and rules. Your issue is `<ID>` in `<backlog>`. Branch `vs-<id>-<short-name>`, worktree `<repo>/.worktrees/vs-<id>-<short-name>`, from main <sha> (`.env` and `secrets/dev-secrets.json` are in place).

## How (variant 1: design stop)

- **Design stop first.** Before you write code, send a design report and wait for the answer:
  - <what to find and measure: every field, route, path or cost the issue is about, each with file and line>;
  - <the options, the worst case of each, and your choice>;
  - your Owns list, and every file outside it as a planned contract diff.
- Then build. <The NFRs and rules that bind this issue, and what must never appear: a masked value, a secret, a private value.>

## How (variant 2: no design stop)

- No separate design stop: build it and report. Stop early only if <the condition, for example: the right fix needs a contract change you cannot express as a diff, or a dependency change>.
- <What to reuse (name the helper and the issue that built it), what not to copy.>

## Always

- Contract diffs to `<repo>/var/orchestration/handoffs/<id>-contract-<n>.diff`.
- Never weaken a test. New UI strings through i18n.
- No comments in what you write (VL-1): only WORKAROUND and EXTERNAL lines; docstrings are fine.
- `make check` through the guard at the end, with the contract diffs applied.
