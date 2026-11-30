"""Write the golden snapshot of the ``sla`` baseline (FT-040).

    uv run python packages/policy/tests/golden/write_sla_snapshot.py

``sla-2026-11.json`` is the canonical JSON of the SLA values as they were before
configuration: the ``sla_policies`` rows of the demo seed with the choice the ticket API
made per ticket type, ``vibesoar_policy.sla.VULNERABILITY_SLA_DAYS`` and the severity days
of the vulnerability decision. It was written once, in the commit that made the ``sla``
domain, and never changes: ``tests/test_sla_config.py`` compares the compiled baseline with
it byte for byte, and the tests of the API and the worker compare it with those sources.
"""

from pathlib import Path

from vibesoar_policy.config.sla.compiler import compile_baseline

GOLDEN = Path(__file__).with_name("sla-2026-11.json")


def main() -> None:
    GOLDEN.write_text(compile_baseline().to_json(), encoding="utf-8")


if __name__ == "__main__":
    main()
