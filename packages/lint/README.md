# The repository lint (`vibesoar_lint`, AN-075)

These rules check KNOTS's own code. Content rules (`KL-<n>`) are in `packages/knots-sdk/src/knots/lint/`, and a bank's own rules (`BL-<n>`) are in `config/lint/`. Each repository rule has an id `VL-<n>`, a severity, a title and a three-part message: what is wrong, what to write instead and the path of a good example. It has an entry in the generated catalog [`docs/lint-rules.md`](../../docs/lint-rules.md), and its tests include a bad and a good example. The package uses only the standard library and the SDK's catalog types. It is a development tool: the backend image leaves it out.

## VL-1: no comments, except a workaround or an external dependency

This is the user's decision 2 of 2026-11-23: the code must be clear enough on its own, so use names instead of comments. Rename, extract a function whose name says what the block does, or give the value a named constant.

**Allowed comments**, the same in Python (`#`) and in TypeScript and JavaScript (`//`, `/* */`):

- `# WORKAROUND(<issue id or upstream link>): <what and until when>`;
- `# EXTERNAL(<system>): <what the external dependency requires>`;
- a note fits one line: a continuation line is a comment of its own, and is refused;
- a tool pragma with a reason:
  - Python: `# noqa: S603 <reason>` or `# noqa: S603 - <reason>` (the reason starts with a letter, so `# noqa: S603 (<reason>)` is refused), `# ruff: noqa: E501 <reason>`, `# pragma: no cover <reason>`, `# fmt: skip  # <reason>`. Ruff honours that last form; it does not honour a reason after `# fmt: off`, so `fmt: off` is refused.
  - TypeScript: `// eslint-disable-next-line <rule> -- <reason>` (`eslint-disable`, `-line`; `eslint-enable` needs no reason), `// @ts-expect-error <reason>`, `// @vitest-environment <env> -- <reason>`, `/// <reference ... />`;
- a shebang, a Python encoding line (lines 1 and 2), and `SPDX-License-Identifier` and `SPDX-FileCopyrightText` lines.

**One form check for content and code.** The note forms, the `noqa` suppression and the ad-hoc tags come from `knots.lint.comments` (AN-082, shared with the content rule KL-33): `allowed_form` and `adhoc_tags` in Python (`forms.py`). The ESLint rule copies the `WORKAROUND_PATTERN` and `EXTERNAL_PATTERN` sources and the `ADHOC_TAGS` and `ADHOC_PHRASES` lists, and it reads a comment as `#` plus its text. `tests/test_eslint.py::test_the_eslint_rule_mirrors_the_shared_form_check` fails when the copy and the SDK differ. Where a line may stand (a shebang, an encoding line) and the tool pragmas beyond `noqa` are VL-1's own. `TODO`, `FIXME`, `HACK`, `XXX`, "for now" and "temporary" are refused anywhere, even inside a note, and the message names the tag. That is stricter than KL-33, which names "for now" and "temporary" only outside a note. A bare pragma is refused. In Python, tokenize finds the comments, so a `#` inside a string is never one. In TypeScript, ESLint's parser finds them.

**Docstrings and doc blocks are where the why goes** (the user's decision of 2026-11-25, AN-086): an NFR or ADR reference, the security reasoning. VL-1 never counts them:

- Python: the docstring of a module, class or function, and an attribute docstring (a string right after an assignment in a module or class body);
- TypeScript and JavaScript: a `/** … */` doc block directly before a declaration. "Directly" means the next token is code and starts on the line after the block, or on the same line; a blank line or another comment in between breaks it. The declarations are: `export`, `export default`, a function, a class, `const` or `let`, an interface, a type, an enum and its members, a namespace, a method or a property of a class, and a member of an interface. A property of an object literal counts only when the object is the direct initializer of a `const`, possibly through `as const` or `satisfies`: a named table such as a message catalog or a route map. `eslint/no-comments.js` (`isDocBlock`) walks from the node at the next token up through the parents that start at the same token.

What documents nothing is still a comment: a Python string statement in any other place (inside a function body after its docstring, in a branch, after a call), and a `/** */` before a statement, after a blank line, before another comment, at the end of a file, before `var`, or before the property of an inline or nested object.

For reference, outside VL-1: contract model docstrings become the OpenAPI descriptions, a module's `__doc__` can be its CLI help, and knots-sdk's docstrings are the authors' reference.

**Scope** (`scope.json`, read by both checks):

- In: the tracked and untracked (not ignored) files under `apps/`, `packages/`, `scripts/`, `e2e/` and `infra/`, and `eslint.config.js`. This includes tests and migrations.
- Out: generated code (`packages/contracts-ts/src/generated/`) and the content that KL-33 (AN-082) checks, which is customer-style content with its own tests: `scripts/demo_capabilities/detection/`, `scripts/demo_connectors/<connector>/` and `infra/notebooks/template/`. `capabilities/`, `flows/` and `content-versions/` lie outside the roots.

## VL-2 to VL-10: the prose rules of CLAUDE.md as checks (AN-076)

Each rule's why, its fix, its bad and good examples and its allowed places are in the catalog [`docs/lint-rules.md`](../../docs/lint-rules.md). None of them has a baseline: the repository passes each one.

| Rule  | Checks                                                                                                                                                                                            | Runs in                                                                                                | Replaces                                                                                                          |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| VL-2  | UI text outside the i18n catalog: JSX text, a string child, `title`, `placeholder`, `alt`, the ARIA attributes that hold text                                                                     | ESLint `knots/vl-2-ui-strings` (`eslint/i18n.js`)                                                      |                                                                                                                   |
| VL-3  | an absolute `http(s)`/`ws(s)` or protocol-relative URL anywhere in the web app (NFR-01)                                                                                                           | ESLint `knots/vl-3-no-absolute-urls` (`eslint/urls.js`)                                                |                                                                                                                   |
| VL-4  | a string constant with an absolute URL and a literal host in `apps/api/src` and `apps/worker/src`, outside three named files (NFR-01, NFR-02)                                                     | `vs-repo-lint rules` (`urls.py`)                                                                       |                                                                                                                   |
| VL-5  | the import boundaries: the API runs no kernel and starts no process, only the kernel package starts a host, apps read `active_policy()` (CF-012), the mocks stay offline, the lint engine is pure | `vs-repo-lint rules` (`boundaries.py`)                                                                 | the CF-012 grep of `make lint-bans` and the AST tests named in the catalog                                        |
| VL-6  | the web app reaches the API only through `@vibesoar/contracts-ts`                                                                                                                                 | ESLint `knots/vl-6-through-the-contract` (`eslint/api-boundary.js`)                                    |                                                                                                                   |
| VL-7  | every contract model has camelCase JSON; the TAXII exemption is checked                                                                                                                           | `vs-repo-lint rules` (`camel.py`)                                                                      |                                                                                                                   |
| VL-8  | every changing contract route reaches an `OutboxEvent`; the read-only list hides no write                                                                                                         | `vs-repo-lint rules` (`outbox.py`)                                                                     |                                                                                                                   |
| VL-9  | generated code equals a fresh generate                                                                                                                                                            | `make test`: `packages/contracts-ts/src/generated.test.ts`, `packages/contracts/tests/test_openapi.py` |                                                                                                                   |
| VL-10 | the three Semgrep project rules, offline: SQL from strings, TLS verification off, HTML outside `MarkdownHtml.tsx`                                                                                 | `vs-repo-lint rules` (`sast.py`) and ESLint `knots/vl-10-sanitized-html` (`eslint/inner-html.js`)      | nothing: CI still runs Semgrep with the same rules, and `tests/test_sast.py` keeps the ids equal to `semgrep.yml` |

**Where they apply.** `eslint.config.js` turns VL-2, VL-3 and VL-6 on for `apps/web/src/**`, without the tests (`*.test.ts(x)`, `test/`) and the MSW dev handlers (`devHandlers.ts`), and VL-10 for every TypeScript file outside the folders Semgrep skips (`test/`, `tests/`, `*.test.ts(x)`). The Python rules read every tracked Python file; each rule has its own folders. A test or a non-UI string is left out by these globs and by what the rule reads, never by a suppression on a line.

**How the Python rules run.** `vs-repo-lint rules` parses the files once on four processes for the per-file rules (VL-4, VL-5, VL-10). It then reads the contracts (VL-7) and follows the calls from each route handler through the API and the packages (VL-8), parsing a module only when the walk reaches it. The whole repository takes about 4 s. VL-8 resolves a call through the module's imports. A call on an object it cannot type goes to every class in the modules that define the classes the caller knows, so it errs towards finding an event, and towards finding a write for the read-only routes. Exit codes are the same as `check`'s. `make repo-lint` runs `all`, which is `check` and `rules` in one block.

## VL-11: no private value of the owner's site in the repository (OS-003)

KNOTS is published as open source with a fresh history, so a file git would publish holds nothing of the owner's own installation. `private_scan.py` reads the values from two untracked, git-ignored files of the site folder (`infra/site/` by default, `--site-dir` for another), each private to its owner (mode 0600, else exit 2):

- `site.env`, through OS-002's `scripts/homelab/site_file.py` (`load` and `private_values`, loaded from this checkout by its path, never copied): every non-empty value, a list key such as `KNOTS_SITE_LOCAL_USERS` split at its commas, and every address inside `KNOTS_SITE_LAN_RANGE`. The keys named in `KNOTS_SITE_PUBLIC_KEYS` hold values the owner made public on purpose (a git login that is also the public repository's account): `private_values` leaves exactly those out, the one skip VL-11 and OS-002's `test_site.py` share. A name there that is no key of the file, or that names `KNOTS_SITE_PUBLIC_KEYS` itself, is exit 2, and the note says how many keys are public, never which values. A deny-list entry is never skipped;
- `private-words.txt`, the deny list: one name, email or word per line that the owner never wants published, such as a former employer's name; `#` lines and blank lines are skipped.

**How it matches.** A value matches as a whole word, ignoring case: a letter, digit or `_` on either side makes it part of another word, so a short user name inside a field name (`anaCount`, `field_ana`) is no finding, while `/home/ana/` and `ana-laptop` are. A site value the owner left equal to the example's placeholder for the same key is skipped only when that placeholder is a documentation address or network, or a `.example` name; any other placeholder left in place (a user name, a URL) is a finding, the example's own line included.

**What it reads.** Every path `git ls-files --cached --others --exclude-standard` names: each file's content, each path, and each symlink's target. Ignored files (`var/`, the site files themselves) are never published, so never read.

**What it prints.** `path:line this line holds the value of KNOTS_SITE_PROXY, …`, `line 3 of the deny list private-words.txt` or `an address inside KNOTS_SITE_LAN_RANGE`, never the value. A path that holds a value is printed with the value replaced by its label, and the note names the site folder relative to the tree, or as "the --site-dir folder", never by an absolute path.

**Without the files.** Without `site.env` the deny list alone is used; with neither, a note says so and the rule passes, because a stranger's checkout holds nothing private. A `--site-dir` given on the command line that holds neither file is a usage error (exit 2), so an export never passes on a mistyped folder.

**Where it runs.** In `vs-repo-lint all` (`make repo-lint`, part of `make lint`), and alone as `vs-repo-lint private`. OS-006's export runs it on the exported tree with this checkout's site folder: `uv run vs-repo-lint --root <export> --site-dir <checkout>/infra/site private`. The whole repository takes about 1.5 s on four processes.

## A repeated mistake becomes a rule (AN-077)

**The process** is in the catalog's introduction: when a reviewer (a person or the orchestrator) refuses the same pattern a second time, the fix is a rule, not a note, and the rule's catalog entry names the review it came from. `CatalogEntry.source` is that issue id (`AN-075` for VL-1, `AN-076` for VL-2 to VL-10); the catalog refuses an entry whose source is not an issue id of the backlogs (`knots.lint.catalog.REVIEW_ID`).

**`make lint`'s message is the instruction:** follow the fix it names, never suppress it. The findings come in one block per tool, in the same shape:

```
VL-1 A comment in the repository's code (blocking): 2 findings
  fix: Say it in the code: …
  example: packages/lint/src/vibesoar_lint/tools.py
  apps/api/src/vibesoar_api/sessions.py:12 a comment that is neither a WORKAROUND nor an EXTERNAL note; …
  apps/api/src/vibesoar_api/sessions.py:30 …
suppressions: S608 168, S603 115, … (613 in 33 rules)
baseline: 13011 comment lines of 2207 files left in packages/lint/baseline/comments.json
vs-repo-lint: 2 findings in 1 rule; ran VL-1, VL-4, VL-5, VL-7, VL-8, VL-10
```

- `vs-repo-lint all` (`make repo-lint`) prints the Python block: VL-1 with its ratchet, VL-4, VL-5, VL-7, VL-8 and VL-10, and VL-11 over every published file. `check`, `rules` and `private` print the same shape for their own rules. `report.py` is the reporter.
- `eslint/run.mjs` (`make ts-lint`) runs `eslint .` through the same config and prints the TypeScript block with `eslint/report.mjs`. A repository rule names its catalog text in `meta.docs.repositoryRule`; every other ESLint rule is grouped by its name. `eslint --format ./packages/lint/eslint/report.mjs` gives the same block. The two blocks stay apart because merging them would need a file passed between Node and Python, or a second ESLint run (about 9 s); each summary line names its tool.
- `make lint` runs ruff, ESLint and prettier, the type-ignore ban and `repo-lint`, each to its end. It prints `make lint: failed: <steps>` and exits 1 when any of them failed, so one run shows every block.

**A suppression names exactly the rule it silences, and VL-1 counts it.** A suppression that names no rule silences every rule, so any new finding would pass unseen. VL-1 refuses it whatever the file's baseline allows:

| Refused | Write instead |
| --- | --- |
| `# noqa`, `# noqa:`, `# NOQA`, `# noqa - <reason>` | `# noqa: S603 <reason>` |
| `# ruff: noqa`, `# flake8: noqa` (the whole file) | `# ruff: noqa: E501 <reason>` |
| `// eslint-disable-next-line`, `// eslint-disable-line`, `/* eslint-disable */`, any of them with only `-- <reason>` | `// eslint-disable-next-line <rule> -- <reason>` |

`suppressions.py` finds the Python forms in tokenize's comments, so a string is never one, and ESLint's `knots/vl-1-named-suppressions` (`eslint/suppressions.js`) finds the TypeScript forms. A bare `eslint-disable-line` or file-wide `eslint-disable` silences the very report that refuses it, so `run.mjs` counts such a suppressed report as a finding again (`withRefusedSuppressions`). Plain `pnpm lint` misses those two forms; `make lint` and CI do not. Each block prints the suppressions per rule: the Python block counts each code a `noqa` names, and the ESLint block counts the findings that a directive suppressed. A growing number shows in review. A suppression is never added to make an existing finding pass. `@ts-expect-error <reason>` stays as VL-1 allows it, because TypeScript has no rule id to name. `# pragma: no cover <reason>` and `# fmt: skip` silence the coverage and the formatter, not a lint rule.

**ESLint ignores what git ignores** (`eslint/ignored.js`). `eslint.config.js` reads `git ls-files --others --ignored --exclude-standard --directory` once when it loads, so a scratch script under `var/` never fails `make lint`. Without git the list is empty and the config keeps its own ignores (`OWN_IGNORES`). `--others` names no tracked file, and `tests/test_eslint_report.py` checks that every tracked file ESLint lints today is still linted.

**Repeated mistakes of the run**, each judged once: scratch scripts under `var/` that failed ESLint (AN-086 and an earlier issue) are now ignored as git ignores them. Bare `git stash` in shared worktrees is a git command, not code, so no lint sees it; it stays a rule of the orchestration briefs. A raw `/api/` path in the web app is VL-6.


`baseline/comments.json` counts the refused comment lines of each file as it was when the rule came, lowered by AN-086 when docstrings stopped counting. The rules:

- **A file may never go above its count, and a new file starts at zero.** A file over its count gets one finding per refused comment, because the check cannot tell which one is new.
- **The baseline only shrinks.** `uv run vs-repo-lint baseline --shrink` lowers every entry to today's count and drops files that are clean or gone. It never raises an entry and never adds one. Any issue may run it.
- **The ratchet** (`vs-repo-lint check` and `tests/test_ratchet.py`) works offline and needs no remote:
  - it walks `git log --first-parent` of the baseline file and compares each version with the one at its first parent; a merge is compared with the main it lands on;
  - it compares the working tree with HEAD;
  - a higher count or a new entry is refused;
  - only the file's first version is free, and deleting it and adding it back counts as a raise;
  - in a shallow clone the walk stops at the boundary.
- `baseline --initial` writes the counts of today. It exists for the file's first version, and the ratchet refuses anything it would raise later.
- **Slack.** The check passes at or below the count, so when a cleanup removes a comment without running `--shrink`, a new comment can take its place unseen. Exact counts would conflict on almost every merge of parallel branches, so AN-078's cleanup issues close the gap by driving their files to zero.

## How it runs

```
uv run vs-repo-lint all                  # check, rules and private in one block (make repo-lint, part of make lint)
uv run vs-repo-lint check                # VL-1 on the Python files: baseline, ratchet, unnamed suppressions
uv run vs-repo-lint rules                # VL-4, VL-5, VL-7, VL-8, VL-10
uv run vs-repo-lint private              # VL-11 (--root <tree> --site-dir <folder> for another tree)
pnpm exec node packages/lint/eslint/run.mjs   # ESLint in the same shape (make ts-lint)
uv run vs-repo-lint baseline --shrink    # lower the baseline (Python and, through ESLint, TypeScript)
uv run vs-repo-lint baseline --initial   # the first version only
```

Exit codes: 0 when clean, 1 with a finding or a raised baseline, 2 for a usage or tool error, such as Python that does not parse or a malformed baseline.

**ESLint.** `eslint.config.js` imports `./packages/lint/eslint/plugin.js`, a plain ES module with no dependency, as the plugin `knots`, and turns on `knots/vl-1-no-comments` for `**/*.{ts,tsx,js,mjs,cjs}`. The rule reads `scope.json` and the baseline itself, so `pnpm lint` runs once. `eslint/count.mjs` runs only this rule, with `{ baseline: false }`, to count for the baseline commands. `tests/eslint_probe.mjs` lints texts as named files for the pytest tests, through the real config. A case may carry `baselineFiles`, which the probe passes as the rule's `{ baselineFiles }` option in place of the committed baseline, so the within-and-over-baseline test does not depend on which files the real baseline still lists (AN-108: it failed to load once the baseline held no `.ts` file).

**Speed** (the whole repository, 2,400 Python files and 860 TypeScript and JavaScript files): `vs-repo-lint check` takes about 1.2 s on four processes. The ESLint rule takes about 30 ms of the `eslint .` run. A baseline command takes about 9 s, because it runs ESLint once.

## The catalog

The knots-sdk catalog finds `VL-1` through the entry point `repository` of the group `knots.lint.catalog`, defined in this package's `pyproject.toml` (`vibesoar_lint.catalog:entries`). Only the `vs-lint catalog` command loads that group; a missing or failing provider makes it exit 2, and the engine never loads entry points. After a change to a VL rule, run `uv run vs-lint catalog`.

## Tests

| Test                                                                                    | What                                                                                                                                                                                    |
| --------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test_forms.py`, `forms.json`                                                           | each allowed form passes, each refused form and tag is found; ESLint reads the same `forms.json`                                                                                        |
| `test_comments.py`                                                                      | a new comment is refused; a `#` in a string is not a comment; every allowed form passes in place; docstrings count line by line                                                         |
| `test_docstrings.py`                                                                    | each published place, and the same text elsewhere counting                                                                                                                              |
| `test_baseline.py`, `test_ratchet.py`                                                   | at most the count, a new file at zero, shrink never raises; the ratchet over scratch repositories and over this repository                                                              |
| `test_cli.py`                                                                           | the check's messages (never the comment's text), the scope, `--shrink`, a committed raise                                                                                               |
| `test_eslint.py`                                                                        | the ESLint rule through the real `eslint.config.js`: a doc block before each kind of declaration and before a `const` table's property passes; a `/** */` that documents nothing counts |
| `test_catalog.py`                                                                       | the entry's bad examples find the rule, its good examples are clean, and the catalog holds it                                                                                           |
| `test_urls.py`, `test_boundaries.py`, `test_camel.py`, `test_outbox.py`, `test_sast.py` | VL-4, VL-5, VL-7, VL-8, VL-10: the catalog's bad and good examples, every pattern, the allowed places, and the repository                                                               |
| `test_eslint_rules.py`                                                                  | VL-2, VL-3, VL-6, VL-10 through the real `eslint.config.js`, the left-out files, and the same fix texts as the catalog                                                                  |
| `test_catalog_rules.py`, `test_rules_cli.py`                                            | VL-2 to VL-10 in the catalog, every entry's source; the `rules` and `all` commands' output and exit codes                                                                               |
| `test_report.py`                                                                        | the block: grouping by rule, the fix and example once, the suppressions line and the summary                                                                                            |
| `test_suppressions.py`                                                                  | a bad and a good example of each suppression form, in Python and through ESLint; refused within the baseline; counted per rule                                                          |
| `test_eslint_report.py`                                                                 | the ESLint formatter's block; the git ignores leave every tracked file linted; no git means no extra ignores                                                                            |
| `test_private_scan.py` | VL-11 over scratch repositories with planted fictional values: file, line and key found and the value never printed; whole words; the LAN; paths and symlinks; ignored files; the placeholder skip both ways; the public keys and their refusals; the fallbacks; refused files; another tree; the repository |

## Adding a rule

Give it the next `VL-<n>`. A Python check is a module here: a per-file rule joins `FILE_RULES` in `repository.py`, a whole-program rule `whole_program`, and both run in `vs-repo-lint rules`. A TypeScript check is a rule of `eslint/plugin.js`, turned on in `eslint.config.js`. Add its `CatalogEntry` to `catalog_rules.py:RULE_ENTRIES` with a bad and a good example and its `source` (the issue id of the review it came from), write their tests, then run `uv run vs-lint catalog`.
