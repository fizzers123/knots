# The content lint (`knots.lint`, AN-070)

This is one engine for the content bank teams write: notebooks of ADR 0021, legacy flows of ADR 0011, connector action scripts, and (AN-073) playbook YAML of VS-022 and Sigma-style detection rules. Every check is a **rule** with an id, a severity and a title. Each **finding** gives three things: what is wrong, what to write instead, and the path of a good example in the repository. A finding never quotes a value of the content. Module names, and the request and dataset names declared in metadata, are code, so a message may name them. The catalog of every rule is [`docs/lint-rules.md`](../../../../../docs/lint-rules.md). It is generated from the rules, and a test fails when the two disagree.

The engine is pure: no I/O, the standard library and the SDK only (the repository rule VL-5, `packages/lint`). The same code runs inside the sandbox, at sync and in the editor. Only `cli.py` reads and writes files. The one exception to "standard library only" is the YAML front end `_yaml.py`, which imports the YAML parser; `knots.lint` never imports it at import time, so the sandbox, which imports `knots.lint` and `knots.notebook`, never loads a parser (`tests/lint/test_purity.py`).

## API

| Call | What |
|---|---|
| `lint_notebook(notebook, stem=None, extra=None)` | the findings of a parsed `Notebook`; `stem` is the file name without `.ipynb`, for the kind's prefix |
| `lint_notebook_bytes(data, stem=None, extra=None)`, `lint_script_bytes(data, extra=None)`, `lint_script(text, extra=None)` | the same from bytes; content that cannot be read is finding `KL-11` |
| `lint(content, extra=None)` | any `Content` (`notebook_content`, `script_content`, ...): the KNOTS rules first, then `extra` |
| `playbook_content(document, context=None, source=None)`, `detection_rule_content(document, context=None, source=None)` | a parsed playbook or detection rule (JSON values); the caller parses the YAML (the playbook loader does). `source` is the YAML text: the parser drops comments, so without it KL-33 is not evaluated (`Content.yaml_comments` is `None`) |
| `parse_yaml(data)`, `yaml_documents(files)`, `YamlRefusedError`, `MAX_YAML_BYTES` | the YAML front end (`_yaml.py`, loaded on the first call): the playbook loader's loading (safe loader, no anchors or aliases, no tags, no duplicate keys, at most 256 KiB); in a file the lint reads, content that cannot be read is finding `KL-31` |
| `FLOW_RULES_MIRROR` | the id of the rule `vibesoar_worker.detection.flow_rules --check` is (KL-30) |
| `LintContext(actions, scenarios, rule_files)`, `with_context(content, context)` | what a check needs from beside the file: the facts of the catalog's actions (`ActionFacts`: risk, destructive), the parsed scenario files (a rule's tests, a playbook's response suite), a flow folder's `rules/*.yaml`. `None` means unknown: the rule that needs it is not evaluated |
| `Finding` | `rule_id`, `severity` (`blocking` or `warning`), `title`, `location` (`cell`, `line`, metadata `path`; `key()` such as `cell3:line7` or `metadata.knots.kind`, the place a waiver names), `message`, `fix`, `example`, `alias` (the code the check had before it was a rule), `waivable`; `to_json()` in camelCase |
| `KNOTS_RULES` | the `RuleSet` of the `KL-<n>` rules; `rule(id)` looks one up; `designed` holds the rules guaranteed by design (`DesignedRule`) |
| `bank_rules(rules, checks)` | a bank's own rules (AN-074): ids `BL-<n>` only. They add findings and never replace or silence a KNOTS rule; a check that reports a rule outside its own set is a `LintError` |

A **rule** (`Rule`) declares:
- `applies_to`: a set of `ContentKind` values: `notebook`, `legacy_flow`, `action_script`, `playbook`, `detection_rule`;
- `fix` and `example`, plus `script_example` where a script's example differs;
- for the catalog: `why`, `origin`, `source` (the review the rule came from, an issue id; AN-077), and a `bad` and a `good` `Sample`. The rule tests lint both: the bad sample finds the rule, and the good sample, the paved road, has no finding at all;
- `aliases` and `waivable`.

A **check** is a function from `Content` to `Hit`s. One check may report several rules of its own set, for example one AST walk for syntax and imports.

## The rules today

`KL-1` to `KL-11` are the structural floor:
- the checks `knots.notebook` had before AN-070, with their codes kept as aliases (`stage_retired`, `kind_mismatch`, `request_name_not_literal`, `request_undeclared`, `input_undeclared`, `output_undeclared`), so stored refusals still read;
- the same syntax and import checks for action scripts, against the script's own allowlist (`knots.connector.protocol.ALLOWED_MODULES`, what `ImportGuard` admits at run time);
- KL-11: content that cannot be read.

They are blocking and not waivable, because the kernel does not load content with such a finding.

`Notebook.lint(stem)` keeps its signature and its text word for word. It returns the old text of these floor findings, so nothing that passed before fails and nothing that failed passes. `tests/lint/test_equivalence.py` runs it beside the frozen pre-engine copy (`tests/lint/frozen_v0/`) over every notebook of the repository, as shipped and with each failing check added. `Notebook.problems(stem)` still returns `LintProblem`s with their codes. Rules added later (AN-072) are waivable, so they block promotion but never stop a kernel from loading.

### The safety rules (AN-072)

`KL-12` to `KL-20` are waivable: a blocking one refuses promotion to PROD until an audited waiver lifts it (AN-071), and none of them stops a kernel from loading content. Each lives in a module of its own and `_safety.py` collects them.

| Rule | Severity | What it finds | Module |
|---|---|---|---|
| KL-12 | blocking | a secret-like literal: a string given to a name that says secret (`password`, `token`, `apiKey`, ...), or a value shaped like a private key, a URL or connection string with a password, a JWT, a cloud, source control or chat token, an HTTP credential | `_secrets.py` |
| KL-13 | blocking | an IP address or network, a domain (a curated TLD set without file extensions), a URL host, a mail address or a file hash in an act or decide notebook, a legacy flow of a decision stage, or a script; the `parameters` cell, parameter defaults and docstrings are not read | `_indicators.py` |
| KL-14 | blocking | a request (`knots.fetch`, `knots.lookup_*`, `ctx.request`) in `while <constant>`, a `for` over an endless iterator, or a recursion without a depth guard | `_loops.py` |
| KL-15 | blocking | every `print` | `_output.py` |
| KL-16 | blocking | a bare, `Exception` or `BaseException` handler that never raises; `return`, `break` or `continue` in `finally` | `_swallow.py` |
| KL-17 | blocking | `exec`, `eval`, `compile`, `__import__` | `_dynamic.py` |
| KL-18 | warning | `time.sleep`, `asyncio.sleep` | `_sleep.py` |
| KL-19 | warning | a function longer than 60 lines, blocks nested deeper than 4 (an `elif` chain is one level; a nested function starts again) | `_size.py` |
| KL-20 | warning | ruff's S, B, ASYNC and SIM rules, with ruff's code | `_ruff.py` |

**Ruff.** Ruff is a binary and the engine is pure, so the engine never runs it. `_ruff.py` gives the host the pinned command line (`--isolated --no-cache --exit-zero --target-version py313 --select S,B,ASYNC,SIM`), the content as one Python file with a map back to cells and lines, and the mapping of ruff's JSON report to KL-20 findings. `vs-lint check --ruff` runs the ruff of `uv.lock` (the dev dependency beside this Python, offline) and refuses any other version. A ruff message is never passed on, because some quote the code. The finding names the code and its family. The security-relevant codes are raised to blocking as rules of the engine itself, so they run everywhere, the sandbox and a PROD image without ruff included; ruff ignores them:

| Ruff code | Engine rule | Why blocking |
|---|---|---|
| S105, S106, S107 | KL-12 | a hard-coded password or token (NFR-08) |
| S110, S112, B012 | KL-16 | an error swallowed (`except: pass`, `continue`, a jump in `finally`) |
| S102, S307 | KL-17 | `exec`, `eval`: code the lint and the review cannot read |

SIM105 is ignored too, because its fix (`contextlib.suppress`) is a swallowed error by another name. The other S codes either need a module the import rule already refuses (`subprocess`, `pickle`, `yaml`, `requests`, `os`), or are legitimate in content: S324 flags `hashlib.md5` and `sha1`, which are indicator hashes here. They stay warnings.


### The playbook and detection rule rules (AN-073)

| Rule | Severity | What |
|---|---|---|
| KL-21 | blocking | a high or critical action step without an approval step before it on every path, and without `approvalFromRisk` in the configuration. Needs the action facts, so it runs in the playbook loader (`vibesoar_worker.playbooks.loader`, from the connector SDK's action kinds) and not in `vs-lint` |
| KL-22 | blocking, not waivable | a `blastRadius` that is not `{{ config.<name>Limit }}` of a declared limit. `PlaybookDefinition` already refuses it: the rule gives the message and the catalog entry, and the loader's refusal ends with its fix |
| KL-23 | blocking | a branch that can never run: a ticket type outside `appliesTo`, a value outside the configuration's enum, a step status a later condition can never read, `in []` |
| KL-24 | warning | an input or configuration value no step uses (`approvalFromRisk` and `excludedServiceTiers` are the engine's) |
| KL-25 | warning | a branch no case of the response suite runs (with the suite as `scenarios`) |
| KL-26, KL-27, KL-28 | blocking | a detection rule without a level, without an ATT&CK technique tag, without a scenario whose `ruleIds` names it |
| KL-29 | warning | a bare `*` on a whole field |
| KL-30 | blocking | a flow folder's parameters cell and `rules/*.yaml` differ (what `flow_rules.py --check` did by hand) |
| KL-31 | blocking, not waivable | the YAML is not plain data |
| KL-32 | guaranteed by design | a destructive action without a dry-run preview: `PlaybookEngine.start` refuses a run whose whole-run preview is not ready, so there is no check; the catalog names the proof, `apps/worker/tests/playbooks/test_lint.py` |

Detection rules are checked as files and as the `rules` parameter of a notebook (located `cell<n>:rules[<i>].<key>`). Playbook findings are located by YAML path of indexes (`steps[6].then[0]`), never by a name or value of the content.

### Comments (AN-082)

| Rule | Severity | What | Module |
|---|---|---|---|
| KL-33 | warning | a comment that is not a workaround or an external dependency | `_comments.py` |

The user's decision 2 of 2026-11-23 for content: names instead of comments. Allowed:

- `# WORKAROUND(<reference>): <what and until when>` and `# EXTERNAL(<system>): <what it requires>`;
- in Python, a suppression that names its code and a reason, `# noqa: <CODE>[, <CODE>...] <reason>`. Whether a noqa silences anything is KL-20's business, and KL-20's fix stays: rewrite the line;
- a shebang and an encoding line on lines 1 and 2 of an action script (not in a notebook cell).

An ad-hoc tag (`TODO`, `FIXME`, `HACK`, `XXX`) is refused by name, inside an allowed form too; `for now` and `temporary` are named outside one. Python is read with `tokenize`, so a `#` in a string is never a comment. Every code cell is read, the parameters cell included; markdown cells and docstrings are documentation and are not read. In YAML, `_yaml.comments(text)` takes the spans of the scanner's scalar tokens (a block scalar's from the line after its header): a `#` at the start of a line or after whitespace outside every span is a comment. A suppression in YAML is refused, because no tool reads it. A bank rule cannot raise KL-33 (a bank only adds `BL-<n>` findings), and it can add a stricter rule of its own.

The form check is public and shared with the repository rule VL-1 (AN-075): `knots.lint.comments` has `allowed_form(text) -> CommentForm | None`, `adhoc_tags(text)` and the patterns (`WORKAROUND_PATTERN`, `EXTERNAL_PATTERN`, `SUPPRESSION_PATTERN`, whose `pattern` text an ESLint mirror copies). Where a line may stand (a shebang, a licence header) is each caller's own rule. Tests: `tests/lint/test_comments.py`.

## `vs-lint`

```
uv run vs-lint check [--ruff] <notebook.ipynb | flow folder | script.py> ...
uv run vs-lint catalog [--check] [--output docs/lint-rules.md]
```

`check` also takes playbooks and detection rules (`.yaml`), and `--scenarios <dir>` for the response suite a playbook's branches are checked against. A detection rule's tests are the scenarios beside it: `scenarios/*.yaml` of its flow folder, `<capability>/scenarios/<notebook stem>/` for a notebook. A flow folder's `rules/*.yaml` are compared with its parameters cell.

`check` prints one line per finding, `<path>:<location> <rule id> <severity> <title>`. Below it come the indented `message:`, `fix:` and `example:` lines, and at the end one summary line. A flow folder is linted through its `flow.ipynb`. Exit codes: 0 when clean (warnings alone also exit 0), 1 with a blocking finding, 2 for a usage error (and for ruff missing, of another version or failing, with `--ruff`). `catalog` writes `docs/lint-rules.md`; with `--check` it exits 1 when the file is not current.

`catalog` also renders the entries of other rule sets after the KNOTS rules, in the same shape: the repository rules `VL-<n>` of `packages/lint`. They come from the entry point group `knots.lint.catalog` (`CatalogEntry`, `CatalogBlock`). Only this command loads that group (`tests/lint/test_catalog_entries.py`); the engine never does. A required provider (`repository`) that is missing, fails to load or returns anything but a tuple of `CatalogEntry` is exit 2.

**Every KNOTS and repository rule names the review it came from** (AN-077). The catalog's introduction says the process: when a reviewer refuses the same pattern a second time, the fix is a rule, and the rule's `source` is that review's issue id. `catalog.REVIEW_ID` is the pattern, with the prefixes of the repository's backlogs (`AN`, `AT`, `CF`, `CN`, `FT`, `GP`, `KN`, `LV`, `LY`, `NB`, `RD`, `SM`, `VS`); `tests/lint/test_catalog.py` fails when a backlog adds a prefix. `source_refusal` is the check per rule set: a `KL-<n>` rule and a `VL-<n>` entry must have a source that matches it (`CatalogEntry.source` is required), and `render` raises `SourceError` (exit 2) when one does not. A bank's rule (`BL-<n>`) keeps `source` empty, or gives it as one line: it names its own review in `origin`, and the bank's `config/lint/rules.yaml` is unchanged.

## Adding a rule

1. Give it the next free `KL-<n>`, a severity and a one-line title. The rule and its check go in a module of their own (as `_playbook.py`, `_detection.py`); `_rules.py` adds the module's `RULES` and `CHECKS` to the registry. A rule the platform already makes impossible is a `DesignedRule` with the test that proves it (`proven_by`) instead of a check.
2. Set `source` to the issue id of the review the rule came from. Write a message that says what is wrong, a `fix` that says what to write instead, and an `example` that is a real path of the repository.
3. Write a bad and a good `Sample`. The rule tests pick them up.
4. Run `uv run vs-lint catalog` and commit `docs/lint-rules.md`.

## A bank's own rules (`knots.lint.bank`, AN-074)

The configuration domain `lint` (`config/lint/`, `vibesoar_policy.config.lint`) compiles a bank's rules into `BankRule` values. `bank_rule_set(rules)` makes them a `RuleSet` of ids `BL-<n>`, for `lint(content, extra=...)`. The kinds are a closed set:

- `ForbiddenImport`;
- `ForbiddenCall`: the imports are resolved, and a reference counts like a call;
- `ForbiddenLiteral`: a `BoundedPattern` over string and bytes literals;
- `RequiredMetadata`: `metadata.knots.<field>` of a notebook, or a playbook's top-level field;
- `PlaybookAction`: an action step running a listed action without an approval step before it on every path, or whose action has no dry run (from `LintContext.actions`; not evaluated without them).

A bank rule only adds to the KNOTS rules:

- its message is the bank's fixed text;
- every finding is waivable;
- a KNOTS id is a `LintError`.

`bounded_pattern(source, ignore_case=...)` (`_pattern.py`) checks a pattern against the dialect when the rules load:

- the dialect: no backreference, lookaround, inline flag, lazy or nested quantifier, and at most 256 characters and 256 positions;
- the matcher is a Glushkov automaton that reads each character once, so it never backtracks;
- every refusal is a `PatternError` with `reason`, `message`, `fix` and `example`.

Tests:

- `tests/lint/test_bank_pattern.py`: each refusal; a differential test against `re` over random patterns; linear time on 64 KiB;
- `tests/lint/test_bank_rules.py`: each kind; no value quoted; the KNOTS findings unchanged over every notebook, flow and script of the repository.
