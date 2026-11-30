"""The optional Databricks layer backend (LY-031, ADR 0019 section 6, LAYERS L10 to L14).

Storage only: a Bronze copy and the Silver history on the bank's lakehouse, shipped
asynchronously from the built-in store. Every flow keeps running in KNOTS. Installed only
in the image variant ``<tag>-lakehouse`` (LAYERS L11); found by ``vs-layers`` and the
worker's backend loader through the entry point ``vibesoar.layer_backends: databricks``.

- :mod:`.adapter`: ``DatabricksAdapter`` (``BackendAdapter``) and the entry point;
- :mod:`.backend`: ``DatabricksBackend`` (``LayerBackend``);
- :mod:`.client`, :mod:`.definition`, :mod:`.statements`, :mod:`.transport`: the two REST
  APIs through the instance's broker, as code-defined named requests and statements;
- :mod:`.files`, :mod:`.silver`: what is shipped;
- :mod:`.gaps`: rows the local purge drops before they were shipped;
- :mod:`.harness`: the conformance harness;
- :mod:`.settings`: ``VIBESOAR_LAYERS_DATABRICKS_*``.

See ``README.md`` in the package.
"""

from typing import Final

VERSION: Final = "0.1.0"
"""The adapter's release version (what a conformance report and an activation name)."""
