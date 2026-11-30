"""The ``detection`` domain: the guardrails of the SOC's suppressions and the standing
suppressions as versioned configuration (FT-030, ADR 0025, ADR 0017 CF-050).

``config/detection/`` holds two documents and the bank's suite:

- ``guardrails.yaml``: how wide, how long, which severities and outcomes, who approves
  when, how many (ADR 0025 S3). The floors stay code (SG1 to SG13);
- ``standing.yaml``: KN-013's standing suppressions (denied perimeter traffic, EICAR, ...),
  moved from the worker's ``suppressions.yaml`` with the same rules and values;
- ``tests/*.yaml``: the facts the bank relies on (a signal and its standing rule, a
  request and its outcome, a signal against a proposed suppression).

Modules: ``vocabulary`` (what code fixes), ``schema``, ``compiled``
(``CompiledDetection``), ``compiler``, ``guardrails`` (DET1 to DET5), ``suite``,
``impact`` (the structural diff), ``active`` (``active_detection()``) and ``spec`` (the
domain's ``ConfigDomainSpec``). The suppressions themselves are records, and their pure
rules are ``vibesoar_policy.suppressions``.

Nothing is imported here.
"""
