"""Configuration as versioned content, RBAC first (CF-011, ADR 0017).

The access rules are a versioned document, ``config/rbac/*.yaml``, compiled into the
``PolicySet`` the decision functions read. What a document may express is bounded by
guardrails in code that no document can switch off.

- ``yaml_safe``: the YAML reader (no anchors, aliases, tags, duplicate keys);
- ``schema``: the strict, camelCase schema of ``roles``, ``approvals``, ``activation``
  and ``attributes``;
- ``compiler``: documents → ``CompiledRbac`` (``PolicySet`` and attributes), its canonical
  JSON and SHA-256; ``load_compiled`` for a stored value; the shipped baseline;
- ``guardrails``: G1 to G17, one function each; ``refusals``: the closed catalog;
- ``sweep``: the guardrail suite over every reachable role set, action and resource;
- ``suite``: the bank's access suite format and its runner;
- ``gate``: the promotion gate, the rollback and the containment table of the scopes;
- ``vocabulary``: the floors, ceilings and fixed values of code.

Nothing is imported here: the compiler runs while ``vibesoar_policy`` itself is imported
(``BASELINE`` is the compiled baseline), and ``sweep``, ``suite`` and ``gate`` import the
decision modules.
"""
