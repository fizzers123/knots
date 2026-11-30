"""The ``response`` domain: the configured values of every playbook, as versioned content
(FT-031, ADR 0017 CF-055, ADR 0025 S6).

Each playbook declares what may be configured and within which bounds (its
``configuration`` schema, next to its steps, in the playbook file). The values are this
domain's documents, one per playbook, ``config/response/<playbook-id>.yaml``:
``playbookId``, ``playbookVersion`` and ``values``. Code keeps the ceilings: the action
kinds' risk floors and blast-radius ceilings (CG10), the ``approvals.yaml`` floors (G4)
and NFR-16. Whether the values fit the playbook's schema is checked where the playbook
is, by the worker, before any step starts (the reasons of
``vibesoar_contracts.playbooks.PlaybookRefusalReason``).

Modules:

- ``vocabulary``: what code fixes (the document shape, the names with a meaning in code);
- ``schema``: the strict, camelCase schema of one document;
- ``compiled``: the compiled value ``CompiledResponse``, its canonical JSON and SHA-256;
- ``compiler``: documents → ``CompiledResponse``; the shipped baseline (today's literals);
- ``guardrails``: RSP1 to RSP3, one function each;
- ``suite``: the bank's suite (``config/response/tests/*.yaml``) and its runner;
- ``impact``: the structural diff (``wider``: a higher limit, a higher or removed
  ``approvalFromRisk``, fewer excluded tiers, longer days, a new playbook's values);
- ``active``: the loaded version a job reads (``active_response()``);
- ``spec``: the domain's ``ConfigDomainSpec``.

Nothing is imported here.
"""
