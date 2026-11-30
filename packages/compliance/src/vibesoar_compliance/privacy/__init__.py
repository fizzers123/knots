"""The ``privacy`` domain: personal-data breach handling as versioned configuration (AN-012,
ADR 0028 PD6, ADR 0017).

``config/privacy/`` holds one document and the bank's privacy suite:

- ``breach.yaml``: the controllers and their DPO teams, the vocabularies of an assessment
  (data categories with their marks, subject categories, likely harms), the bank's risk
  method (matrix and floors), the data-subject notice templates and the retention;
- ``tests/*.yaml``: the bank's reading of the method (ratings and inputs), the signals an
  assessment gives, who signs off per controller, and the templates it relies on.

> **Decision support, not legal advice.** The shipped document is a demo example
> (``validated: false``); the bank's DPO and Legal check it.

Version 1 is the shipped baseline (``baseline/breach.yaml``); nothing decided before it.

Modules:

- ``vocabulary``: what code fixes (the document, bounds, kept entries, level order);
- ``schema``: the strict document model;
- ``compiled``: ``CompiledPrivacy``, its canonical JSON and SHA-256;
- ``compiler``: documents → ``CompiledPrivacy``; the shipped baseline;
- ``guardrails``: PRV1 to PRV6, one function each;
- ``method``: what a version decides (controllers, the suggested rating, the signals, the
  classification, the sections of a notice);
- ``suite``: the bank's privacy suite and its runner;
- ``impact``: the structural diff of the impact report;
- ``active``: the loaded version a request reads (``active_privacy()``);
- ``spec``: ``PrivacySpec``, the domain's parts of the life cycle.

Owner: ``VIBESOAR_CONFIG_OWNER_GROUP`` (``ciso-office``), by the user's decision (ADR 0028
Q6). Every change needs the owner approval.

Nothing is imported here.
"""
