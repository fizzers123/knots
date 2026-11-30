"""Write the golden snapshot of the ``connectors`` baseline (FT-061).

    uv run python packages/policy/tests/golden/write_connectors_snapshot.py

``connectors-2026-11.json`` is the canonical JSON of the connector instances and step
providers as they were before configuration: every content connector on the mock world
from the environment (``vibesoar_worker.connectors.instances``: tenant ``prod``, slot
``api-token`` -> ``<id>/api-token``, the lakehouse's OAuth client) and the
``step_providers`` rows of the demo seed. It was written once, in the commit that made the
``connectors`` domain, and never changes: ``tests/test_connectors_config.py`` compares the
compiled baseline with it byte for byte, and the worker's tests
(``apps/worker/tests/connectors/test_configured_instances.py``) compare it with the
env-derived instance of every content connector and with the seeded providers.
"""

from pathlib import Path

from vibesoar_policy.config.connectors.compiler import compile_baseline

GOLDEN = Path(__file__).with_name("connectors-2026-11.json")


def main() -> None:
    GOLDEN.write_text(compile_baseline().to_json(), encoding="utf-8")


if __name__ == "__main__":
    main()
