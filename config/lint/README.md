# `config/lint/`: a bank's own lint rules (AN-074)

The bank's own rules for the content its teams write: notebooks, legacy flows, connector action scripts and playbooks. They are versioned content with the same life cycle as every other domain ([ADR 0017](../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md)): sync, deploy to TEST with a justification, impact report with the shadow report, owner approval bound to the hashes, four-eyes promotion, degraded, bounded rollback, break-glass, and loading with verification in every process. The rules run in the content lint ([`knots.lint`](../../packages/knots-sdk/src/knots/lint/README.md)) after the KNOTS rules (`KL-<n>`, catalog [`docs/lint-rules.md`](../../docs/lint-rules.md)), and **only add to them**. The code is `vibesoar_policy.config.lint` (see [`packages/policy/README.md`](../../packages/policy/README.md)).

| File | What it holds |
| --- | --- |
| `rules.yaml` | the rules: id `BL-<n>`, a kind, a severity, a title, the message in three parts (`message`, `fix`, `example`), `why`, `origin`, and a `bad` and a `good` example |
| `tests/*.yaml` | the bank's suite: a piece of content and the rules it must find (`expect.findings`) or must not find (`expect.absent`); `pinned: true` also guards a rollback |

## The rule language

A closed set of kinds. Each kind has its own fields, and any other key is refused.

| Kind | Fields | Finds | Content |
| --- | --- | --- | --- |
| `forbidden_import` | `modules` | an import of a module or of a module below it (`xml.etree` covers `xml.etree.ElementTree`) | notebooks, legacy flows, scripts |
| `forbidden_call` | `calls` | a call of a dotted name, or a reference to it, after the imports are resolved (`from hashlib import md5 as f; f()` is `hashlib.md5`); a module name covers everything below it | notebooks, legacy flows, scripts |
| `forbidden_literal` | `pattern`, `ignoreCase` | a string or bytes literal that the bounded pattern finds anywhere in it | notebooks, legacy flows, scripts |
| `required_metadata` | `field` | `metadata.knots.<field>` of a notebook, or the top-level `<field>` of a playbook, missing or empty (dotted for a nested key) | notebooks, legacy flows, playbooks |
| `playbook_action` | `actions`, `requires` (`approval`, `dry_run`) | an action step running a listed action (an id, or a capability prefix such as `pam`) without an approval step before it on every path, or whose action has no dry run | playbooks |

A playbook example states the facts of the actions it runs (`actions: {pam.checkout_account: {risk: high, supportsDryRun: true}}`); in sync and promotion they come from the connector SDK's action kinds. Without them, `dry_run` is not evaluated (unknown is never read as empty). No bank rule kind reads a detection rule (LNT7).

**Every field of a rule:**

- `severity` is `blocking` or `warning`. A blocking finding refuses promotion to PROD until an audited waiver lifts it, the same path as a KNOTS blocking rule: a second approver, a reason, an expiry, one rule at one location of one content hash (AN-071). A warning is shown and never blocks.
- `message` says what is wrong, `fix` says what to write instead, and `example` is the path of a good example in the content repository.
- A finding shows the rule's own text and its location. It never quotes the content: no literal, no value, no indicator.
- `origin` says where the rule came from, such as a review, an incident or a policy, and never names a person.

**The bounded pattern** of `forbidden_literal` is a small subset of Python's `re`:

- what it may contain: characters, `.`, `\d \w \s` and their negations, `\t \n \r`, escaped punctuation, classes, `(...)`, `(?:...)` and `|`;
- the quantifiers `? * + {m,n}`, with n at most 50, on a character, a class, or a group with no quantifier inside;
- `^` only first and `$` only last.

It is checked when the rules load, not when they match. It also cannot backtrack: it compiles to an automaton that reads each character once. Refused patterns are backreferences, lookaround, named groups, inline flags (use `ignoreCase`), lazy or possessive quantifiers, nested quantifiers, more than 256 characters or 256 positions, and a pattern that matches the empty string. Each refusal names its reason (`pattern_nested_quantifier`, ...), and `knots.lint.bank.PatternError` says what to write instead.

## Guardrails in code

The guardrails live in `vibesoar_policy.config.lint.guardrails` and hold whatever the owner approved.

| Guardrail | Refuses | Reason code | When |
| --- | --- | --- | --- |
| LNT1 | an id other than `BL-<n>` (a KNOTS `KL-<n>` or repository `VL-<n>` id above all), or an id used twice | `rule_id_not_bank`, `duplicate_value` | compile, load |
| LNT2 | a title, message or fix naming a `KL-` or `VL-` rule; a title equal to a KNOTS rule's | `names_knots_rule`, `shadows_knots_rule` | compile, load (titles: compile) |
| LNT3 | a rule the engine would not let a waiver lift | `bank_rule_not_waivable` | compile, load |
| LNT4 | a pattern outside the bounded dialect | `pattern_*` | compile, load |
| LNT5 | a bad example that does not find its rule; a good example with any finding, KNOTS's or the bank's | `example_does_not_find`, `example_not_clean` | compile, guardrail suite |
| LNT6 | an example path that is absolute, has `..` or is a URL | `example_path_invalid` | compile, load |
| LNT7 | a kind applied to content it cannot read (metadata of a script), a kind listed twice | `rule_kind_not_readable`, `duplicate_value` | compile, load |

There is no key to disable, waive, lower, allow or replace a rule. Such a key is refused as `unknown_key`.

In the engine, `knots.lint.lint(content, extra=...)` runs the KNOTS rules first and appends the bank's findings. Bank findings never replace or remove a KNOTS finding (`packages/knots-sdk/tests/lint/test_bank_rules.py` proves this over every notebook, flow and script of the repository).

## Version 1, the owner, the shadow report

- **Version 1 is the shipped baseline**, byte for byte (`packages/policy/src/vibesoar_policy/config/lint/baseline/rules.yaml`). It holds five fictional example rules, one per kind, and the shipped content passes every one:
  - `BL-1`: no `urllib.parse` in an action script;
  - `BL-2`: no MD5 or SHA-1 fingerprint;
  - `BL-3`: no `*.corp.example` host in a literal;
  - `BL-4`: a legacy flow has a description;
  - `BL-5`: a playbook checks out a privileged account only after an approval step, with an action that has a dry run.

  The suite stays in the checkout. Committing it is a change, version 2, through the life cycle.
- **The owner approves every change**, a narrowing too. A new blocking rule can hold back a fix the SOC needs, and a removed one lets through what the bank forbade. The owner team is `VIBESOAR_CONFIG_OWNER_GROUP` (the CISO office, approving role `approver`).
- **The shadow report.** A lint version decides no access and no signal, so the gate's shadow window is waived. In its place, the impact report holds the shadow report after the structural diff (area `lint_rule`): the candidate's rules run over every content item in PROD, linted once with PROD's bank rules and once with the candidate's.
  - Each item gets a line per severity whose count changes (area `lint_shadow`, path `content.<kind>.<item>.<severity>`), and `totals.<severity>` sums them.
  - Lines carry content ids and counts only.
  - The promoter confirms the hash of that report and the owner approves it, so a version is never promoted before its shadow report was read.
  - More than 5000 items is refused, never cut short.
  - **What it read** (`shadowCoverage` of the impact report): per content kind the items read and the items not covered, with why (a chain that names no notebook: `notebook_chain_unknown`), never left out silently. The content set is every flow version in PROD (flow kinds and legacy flows), every request notebook in PROD (Bronze intake, Bronze requests, Act), and every action script of a product connector in PROD; a baseline version is read from the release's shipped folder.
  - **A stale report never passes.** The coverage records the digest of the content set (kind, id and SHA-256 of every item). At promotion the gate reads PROD's content set again and refuses `impact_stale` when the digest differs; the report is computed again and the owner approves the new one.

## Fail closed

`lint` is a scoped domain. While it has nothing loadable:

- every content promotion refuses with `lint_config_unavailable` (`vibesoar_policy.config.lint.active.promotion_rules`). Content is never promoted past bank rules that could not be checked;
- sync and the editor still show the KNOTS findings, with the note `bank_rules_unavailable` (`display_rules`), instead of failing the page.
