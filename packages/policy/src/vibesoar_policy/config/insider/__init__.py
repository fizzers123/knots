"""The ``insider`` domain: the guardrails of insider risk cases as versioned configuration
(AN-021, ADR 0029 IR8, ADR 0017).

``config/insider/`` holds one document and the bank's insider suite:

- ``guardrails.yaml``: the trigger kinds enabled, the legal entities covered (with their
  country and rules), the review period, extension and case duration, the collection
  window, the retention per outcome, the reveal's duration and readers, and the
  ``dpiaReference`` and ``employeeNoticeReference``;
- ``tests/*.yaml``: triggers accepted and refused, reveals, collections, review dates and
  deletions due.

> **Decision support, not legal advice.** The shipped document is a demo example
> (``validated: false``); the bank's DPO and Legal check it.

Version 1 is the shipped baseline (``baseline/guardrails.yaml``); nothing decided before it.

Modules:

- ``vocabulary``: what code fixes (the document, the ceilings, the UEBA terms, the rules);
- ``schema``: the strict document model;
- ``compiled``: ``CompiledInsider``, its canonical JSON and SHA-256;
- ``compiler``: documents → ``CompiledInsider``; the shipped baseline;
- ``guardrails``: IRG1, IRG6, IRG8 and INS1 to INS3 on a version, one function each;
- ``floors``: IRG1 to IRG8 and the ceilings of IR5 and IR6 on one case (opening,
  collection, reveal, extension, deletion), and the retention sweep's seam;
- ``suite``: the bank's insider suite and its runner;
- ``impact``: the structural diff of the impact report;
- ``active``: the loaded version a request or job reads (``active_insider()``);
- ``spec``: ``InsiderSpec``, the domain's parts of the life cycle.

Owner: ``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP`` (``dpo-ch``, role ``approver``), by the
user's decision (ADR 0029 Q4). A wider change needs the owner; a narrowing the two
platform admins.

Nothing is imported here.
"""
