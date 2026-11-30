# `content_lint`: the lint where content enters, and its waiver (AN-071)

The content lint of AN-070 (`knots.lint`, one engine, rules `KL-<n>` with three-part messages) runs wherever content enters KNOTS. **Severity decides** (the user's decision of 2026-11-23):

- a **blocking** finding refuses the promotion to PROD; only an audited waiver lifts it;
- a **warning** is shown in the editor, on the capability page and on the TEST card, and never blocks.

| Module | What |
| --- | --- |
| `engine.py` | `LintInput`: one file of a version with what its checks read beside it (scenarios, rule files), and the hash a finding binds to. `run`: the engine, plus ruff's warnings (KL-20) where the pinned ruff exists |
| `store.py` | `lint_results`: the findings per content hash and rule set. `record_sync` (the syncs), `findings_for` (the gate and the report: stored, or linted now and stored) |
| `rules.py` | The rule set: KNOTS's rules, and the seam for a bank's own rules (AN-074); the source itself is `vibesoar_api.content_lint_bank` |
| `facts.py` | `lint_facts`: what every gate's facts builder adds (`vibesoar_policy.lint.LintFacts`). `report`: the `get*Lint` answer |
| `waivers.py` | `lint_waivers`: rows, policy facts, views (the reason and the note rendered sanitised) |
| `subjects.py` | A version as the waiver steps see it: notebook, legacy flow, connector |
| `steps.py`, `routes.py` | The report and the waiver's request and decision |

## Where it runs

- **At sync** (one call each, after the versions are registered):
  - `syncNotebooks` (`notebooks/sync.py`): the notebook of every new version, with the scenario files of `scenarios/<stem>/`.
  - `syncFlowVersions` (`flows/service.py::_sync_flow`, `flows/lint.py`): the notebook of every new flow version, with its `scenarios/*.yaml` and `rules/*.yaml`, and every rule file with the scenarios as its tests (`vs-lint check flows/<id>` reads the folder the same way).
  - `syncConnectorDefinitions` (`connector_content/lifecycle.py::_sync_connector`, `connector_content/lint.py`): every action script `actions/<name>.py` of every new version.

  The sync stores the findings with the display rule set and adds ruff's warnings (KL-20) where the pinned ruff exists beside the interpreter (`knots.lint.cli.pinned_ruff`). The API image has no ruff, so there KL-20 is not run; a missing or failing ruff is never a finding and never blocks. A blocking finding never stops a sync: it refuses the promotion.
- **At the gate:** `notebook_promotion_allowed`, `promotion_allowed` (flows) and `connector_promotion_allowed` each have a `lint` check. All three use the one gate rule `vibesoar_policy.lint.lint_outcome`. The facts builders (`notebooks/facts.py`, `flows/service.py`, `connector_content/facts.py`) read the version's files at its commit, verify their hashes, and take the stored findings for the rule set in force. When no result exists for that rule set (a KNOTS release changed a rule, or the bank's rule set changed), they lint again and store the result. Unreadable content or a stored result that does not read gives `lint_unavailable`, and an unavailable bank rule set gives `lint_config_unavailable`. Both refuse (fail closed).
- **In the editor:** `infra/editor/claude/knots_claude/hook.py` (after each edit) and `make nb-test` (`nbtest.py`).
- **Playbooks** have no promotion: the shipped playbooks are worker code reviewed by PR, and AN-073's `test_the_shipped_library_passes` keeps them clean in `make check`. So there is no playbook gate.

## The content hash

A finding binds to the hash of its `LintInput`:

- for a file without context (an action script), this is the file's SHA-256;
- otherwise it is the SHA-256 of the file's hash and the hashes of the context files in order (a notebook's scenarios, a flow's rule files).

A change of the file, or of what its checks read, is a new hash. A new hash drops every waiver of the old one.

`lint_results` is keyed by kind, content hash and rule-set hash (`rules.KNOTS_RULES_SHA256`: the rules' ids, severities, waivable flags, titles, fixes and the engine's own source; combined with a bank rule set's compiled hash). A result is written once and never changed or deleted (a trigger).

## The waiver

It reuses the read shadow waiver of AN-048 (`notebooks/waivers.py`, `waiver_steps.py`, `vibesoar_policy.notebooks.shadow_waiver_decision_allowed`).

**Shared with that waiver:**

- **Four eyes.** The requester holds the deploy right and `platform_admin`. The decider holds the promotion right and passes exactly that gate's `four_eyes` check. The decider is never the requester (`own_waiver_request`), the author (`own_commit`), a contributor (`own_contribution`) or the deployer (`own_deployment`). An admin never approves a waiver of their own content. The promoter never promotes on a waiver they requested (the `lint` check: `own_waiver_request`, 403).
- **Markdown handling.** The reason and the note are Markdown, rendered with `vibesoar_markdown` (HTML disabled, then nh3) and sanitised again in the browser. They are never logged. The audit record carries their SHA-256 only.
- **The record.** One audit record per step (`lint.waiver_requested`, `lint.waiver_decided`) and **no activity entry**. This follows BD-001 (a version is no work item, as for AN-048) and supersedes the backlog's "one activity entry" for AN-071. The version's own history lists every request and decision: the `waivers` of `get*Lint`, shown on the TEST card.
- **Immutable rows.** The request never changes. It is decided once (a trigger) and never deleted.

**New in this waiver:**

- **Scope.** One rule at one location of one content hash of one **version row** (`version_ref`: the `connector_versions` id, or `<flow id>:<version>`). The binding to the version row as well as the hash is the stricter choice. One waiver lifts that one finding; another finding of the same rule elsewhere stays blocking.
- **Expiry.** At most 90 days after the request (`MAX_WAIVER_DAYS`, a check in the table). The expiry limits promotions only: a waiver that has expired lifts nothing at the next promotion, and a new one may be requested. Content already in PROD stays there: an expiry never demotes it.
- **Not waivable.** A rule the engine marks as not waivable is never lifted: the structural floor of `Notebook.lint` (KL-1 to KL-11), KL-22 and KL-31. A request for one is refused `lint_not_waivable`.
- **Warnings.** A warning is never waived, because it never blocks (`lint_not_blocking`).

A bank's rules (`BL-<n>`) enter the gate exactly as KNOTS's do, and they are waivable.

### Routes (tag `lint`)

| Operation | Right | |
| --- | --- | --- |
| `getNotebookLint`, `getFlowLint`, `getConnectorLint` | the version's read right | findings with their fix, counts, `canWaive`, the waiver history |
| `request*LintWaiver` | deploy + `platform_admin`, version in TEST | 409 `not_in_test`, `lint_unavailable`, `lint_config_unavailable`, `lint_finding_missing`, `lint_not_blocking`, `lint_not_waivable`, `lint_expiry_invalid`, `justification_missing`, `waiver_exists` |
| `decide*LintWaiver` | promote, the gate's four eyes | 403 `own_waiver_request`, `own_commit`, `own_contribution`, `own_deployment`, `promoter_not_admin`, `author_not_admin`, `no_rule`; 409 `waiver_decided`, `waiver_stale`, `waiver_expired`, `lint_unavailable`, `lint_config_unavailable` |

The flow and connector waiver routes are refused for a moved flow or a notebook's connector chain (`moved_to_notebooks`), as their other mutating routes are.

## A bank's own rules (AN-074)

`vibesoar_api.content_lint_bank.BankRules` is the source the API installs at start (`setup`). It is the `lint` configuration domain of AN-074 (`vibesoar_policy.config.lint.active`), the version the configuration runtime binds for the request. It is a package of its own, imported by nothing but the API's start, so no worker job reaches the lint domain's reader through the life cycles (`apps/worker/tests/config_loading/test_domain_scope.py`). A process that never installs it (the worker) has `rules.Unconfigured`, which refuses every promotion.

- `promotion_rules()`, what the gates read, gives the bank's rule set with its compiled hash, combined with KNOTS's (`combined_sha256`). While no `lint` version is loaded, or the domain is fenced off for a job, AN-074 answers `BankRulesUnavailable`. `content_lint_bank` maps that, in this one place, to `BankRulesUnavailableError`. The facts then say `bank_rules_unavailable`, and every gate refuses **`lint_config_unavailable`** (fail closed): no promotion, no waiver request, no approval.
- `display_rules()`, what the sync and the capability page read, gives KNOTS's rules alone with the note `bank_rules_unavailable` when the bank's cannot load.
- The editor (the Claude hook and `make nb-test`) runs in its own container without the configuration runtime. It lints with KNOTS's rules and says so in its output: the bank's rules run at sync and in the gate.
- `rules.using(source)` installs another source; `KnotsOnly` is KNOTS's rules alone.
- The API tests of the life cycles, and the worker tests that promote, bind the source and `lint` version 1 (autouse `bank_lint_rules`: `rules.using(BankRules())`, `use_lint(compile_baseline())`), as the API binds the PROD version.

Deployed stacks activate every domain's baseline at start (`config/activation.py`), `lint` included.

Tests: `tests/content_lint/test_engine.py`, `tests/notebooks/test_lint_waiver.py`, `packages/policy/tests/test_lint.py`, `packages/db/tests/test_lint_waivers_schema.py`.
