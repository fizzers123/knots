"""Write the golden snapshot of the ``compliance`` baseline (FT-050).

    uv run python packages/compliance/tests/golden/write_compliance_snapshot.py

``compliance-2026-11.snapshot`` is the canonical JSON (``CompiledCompliance.to_json``; not a
``.json`` file, so no formatter rewrites its bytes) of every regime and framework as the file
loader read them before configuration (``load_catalog()`` of the shipped data): every
deadline with its offsets, anchors and calendar, every criterion, every control with its
capabilities and evidence queries. It was written once, in the commit that made the
``compliance`` domain, from ``load_catalog()`` (not from the compiler), and never changes:
``test_config_golden.py`` compares the compiled baseline and today's loader with it byte
for byte.
"""

from pathlib import Path

from vibesoar_compliance import load_catalog
from vibesoar_compliance.config.compiled import CompiledCompliance

GOLDEN = Path(__file__).with_name("compliance-2026-11.snapshot")


def main() -> None:
    GOLDEN.write_text(CompiledCompliance.from_catalog(load_catalog()).to_json(), encoding="utf-8")


if __name__ == "__main__":
    main()
