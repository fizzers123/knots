"""Write the golden snapshot of the ``detection`` baseline (FT-030, ADR 0025 S7).

    uv run python packages/policy/tests/golden/write_detection_snapshot.py

``detection-2026-11.json`` is the canonical JSON of version 1: the demo guardrails of
ADR 0025 S3 and the standing rules. ``detection-kn013-standing.json`` was written once from
KN-013's own code, before its ``suppressions.yaml`` was deleted from the worker
(``default_suppressions().model_dump_json(by_alias=True)``, canonical): it is the record of
the table of before, and ``tests/test_detection_config.py`` proves that the compiled
baseline's ``standing`` equals it byte for byte. Neither file ever changes. Both are laid out
by the repository's formatter (``pnpm exec prettier --write``) after writing; the tests
compare the canonical JSON of their values (``compiled.canonical``).
"""

from pathlib import Path

from vibesoar_policy.config.detection.compiler import compile_baseline

GOLDEN = Path(__file__).with_name("detection-2026-11.json")


def main() -> None:
    GOLDEN.write_text(compile_baseline().to_json(), encoding="utf-8")


if __name__ == "__main__":
    main()
