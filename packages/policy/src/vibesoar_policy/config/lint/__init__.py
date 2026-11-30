"""The ``lint`` domain: a bank's own lint rules as versioned configuration (AN-074).

``config/lint/`` holds one document and the bank's suite:

- ``rules.yaml``: the bank's rules, ids ``BL-<n>``, a closed set of kinds (a forbidden
  import, call or literal pattern, a required metadata field), each with a severity, the
  three-part message and a bad and a good example (``vibesoar_contracts.lint_rules``);
- ``tests/*.yaml``: the bank's facts about them (this content finds that rule, this one
  does not).

The rules run in the content lint (``knots.lint``) after the KNOTS rules and only add to
them (LNT1 to LNT7 hold that whatever the owner approves). Modules: ``vocabulary``,
``compiled`` (``CompiledLint``, and its ``knots.lint.RuleSet``), ``compiler``,
``guardrails``, ``suite``, ``impact`` (the structural diff), ``shadow`` (the shadow
report: the candidate over PROD's content), ``active`` (``active_lint()`` and the fail
closed readers) and ``spec`` (the domain's ``ConfigDomainSpec``).

Nothing is imported here.
"""
