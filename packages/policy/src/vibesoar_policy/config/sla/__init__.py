"""The ``sla`` domain: SLA policies as versioned configuration (FT-040, ADR 0017 CF-051).

``config/sla/`` holds three documents and the bank's SLA suite:

- ``policies.yaml``: each policy's targets (minutes, around the clock or working days);
- ``assignments.yaml``: per ticket type and priority the policy a new work item gets;
- ``vulnerability.yaml``: remediation days per host environment and service criticality
  (the strictest affected host decides, ADR 0013) and per severity (no host known);
- ``tests/*.yaml``: the bank's promises, as ceilings ("a critical incident is contained
  within 30 minutes at the latest").

Modules:

- ``vocabulary``: what code fixes (clock semantics, the regulatory ceiling, the orders);
- ``schema``: the strict, camelCase schema;
- ``compiled``: the compiled value ``CompiledSla``, its canonical JSON and SHA-256;
- ``compiler``: documents → ``CompiledSla``; the shipped baseline (today's values);
- ``guardrails``: SLA1 to SLA6, one function each;
- ``suite``: the bank's suite and its runner;
- ``impact``: the structural diff (``wider`` = more time, ``narrower`` = less);
- ``active``: the loaded version a request or job reads (``active_sla()``);
- ``legacy``: the migration path from the ``sla_policies`` table.

Nothing is imported here.
"""
