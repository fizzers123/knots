"""Bronze, Silver and Gold: the built-in Bronze store and the layer backends (ADR 0019).

The signal intake writes Bronze since LY-011 (``vibesoar_worker.signals.intake``).

- :mod:`vibesoar_layers.backend`: the backend protocol and its frozen values;
- :mod:`vibesoar_layers.bronze`: canonical JSON, the writer, the read back with its checks;
- :mod:`vibesoar_layers.seals`: hourly seals in the audit chain and their verification;
- :mod:`vibesoar_layers.retention`: partitions, the purge with the evidence copy;
- :mod:`vibesoar_layers.ceilings`: the source ceilings and the excluded sources;
- :mod:`vibesoar_layers.export`: the export schema of an external backend and its cap;
- :mod:`vibesoar_layers.builtin`: the reference backend;
- :mod:`vibesoar_layers.settings`: ``VIBESOAR_BRONZE_*``.
"""

from typing import Final

VERSION: Final = "0.1.0"
"""The release version of the built-in backend (``LayerBackend.version``)."""
