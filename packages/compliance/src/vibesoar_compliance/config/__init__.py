"""The ``compliance`` domain: reporting regimes and control frameworks as versioned
configuration (FT-050, ADR 0017 CF-052, NFR-13).

``config/compliance/`` holds one document per regime and per framework, and the bank's
compliance suite:

- ``regime-<id>.yaml``: one reporting regime (FINMA, Swiss ISG (BACS), DORA), in the format
  of ``data/regimes/<id>.yaml`` (``RegimeDocument``);
- ``framework-<id>.yaml``: one control framework (NIS2 Article 21), in the format of
  ``data/frameworks/<id>.yaml`` (``FrameworkDocument``);
- ``tests/*.yaml``: the bank's reading of each deadline, as exact due times for fixed
  anchors, and the capabilities each control is covered by.

Version 1 is the shipped data, byte for byte: ``baseline_documents()`` reads
``vibesoar_compliance/data/``, and its compiled value equals the golden snapshot
``packages/compliance/tests/golden/compliance-2026-11.snapshot`` and today's file loader.

Modules:

- ``vocabulary``: what code fixes (document names, bounds, the guardrails CMP1 to CMP5);
- ``compiled``: the compiled value ``CompiledCompliance``, its canonical JSON and SHA-256;
- ``compiler``: documents → ``CompiledCompliance``; the shipped baseline;
- ``guardrails``: CMP1 to CMP5, one function each;
- ``suite``: the bank's compliance suite and its runner;
- ``impact``: the structural diff of the impact report;
- ``active``: the loaded version a request reads (``active_compliance()``);
- ``in_flight``: the deadlines of a reporting clock that started under an earlier version;
- ``spec``: ``ComplianceSpec``, the domain's parts of the life cycle.

Owner: the compliance officer's team (``VIBESOAR_CONFIG_OWNER_GROUP`` until the pipeline
names an owner team per domain). Every change needs the owner approval: a regime is the
bank's reading of a law.

Nothing is imported here.
"""
