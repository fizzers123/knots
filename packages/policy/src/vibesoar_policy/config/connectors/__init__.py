"""The ``connectors`` domain: connector instances and step providers as versioned
configuration (FT-061, ADR 0017 CF-053, ADR 0018 K9).

``config/connectors/`` holds two documents and the bank's suite:

- ``instances.yaml``: per content connector, where it runs (a deployment endpoint such as
  ``mock-world``, or an ``https`` URL), its tenant, the secret **reference** of each slot of
  its definition (never a value), an OAuth client, further non-secret attributes, and
  whether it is enabled;
- ``providers.yaml``: per capability, who provides ``detect``, ``investigate`` and ``act``
  (``builtin`` or a connector with an instance);
- ``tests/*.yaml``: the facts the bank relies on (an instance on its endpoint, a provider).

Modules:

- ``vocabulary``: what code fixes (deployment endpoints, the reference grammar, what looks
  like a value, the code connectors);
- ``schema``: the strict, camelCase schema;
- ``compiled``: the compiled value ``CompiledConnectors``, its canonical JSON and SHA-256;
- ``compiler``: documents → ``CompiledConnectors``; the shipped baseline (today's);
- ``guardrails``: CON1 to CON4, one function each;
- ``suite``: the bank's suite and its runner;
- ``impact``: the structural diff (``wider``: a new instance, endpoint, reference or
  provider; ``narrower``: an instance removed or switched off);
- ``active``: the loaded version a request or job reads (``active_connectors()``);
- ``spec``: the domain's ``ConfigDomainSpec``.

Nothing is imported here.
"""
