"""Write the golden snapshot of the ``response`` baseline (FT-031).

    uv run python packages/policy/tests/golden/write_response_snapshot.py

``response-2026-11.json`` is the canonical JSON of the values that reproduce the literals
the shipped playbooks had before configuration (``isolationType: Full``,
``expirationDays: 90``, ``purgeType: softDelete``), the catalog's blast-radius limits, no
extra gate and no excluded tiers. It was written once, in the commit that made the
``response`` domain, and never changes: ``tests/test_response_config.py`` compares the
compiled baseline with it byte for byte, and the worker's tests
(``apps/worker/tests/playbooks/test_configuration.py``) prove every shipped playbook
previews the same with these values as with its literal file.
"""

from pathlib import Path

from vibesoar_policy.config.response.compiler import compile_baseline

GOLDEN = Path(__file__).with_name("response-2026-11.json")


def main() -> None:
    GOLDEN.write_text(compile_baseline().to_json(), encoding="utf-8")


if __name__ == "__main__":
    main()
