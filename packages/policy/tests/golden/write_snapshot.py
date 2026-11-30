"""Write the golden snapshot of ``BASELINE`` (CF-010).

    uv run python packages/policy/tests/golden/write_snapshot.py

``policy-2026-11.json`` is the canonical JSON of the rule tables as they were in code
before configuration (ADR 0017 section 4). It was written once, in the commit that made
``BASELINE``, and never changes: ``tests/test_policy_set.py`` compares it byte for byte,
and the compiled baseline document (CF-011) must reproduce it.
"""

from pathlib import Path

from vibesoar_policy.baseline import BASELINE

GOLDEN = Path(__file__).with_name("policy-2026-11.json")


def main() -> None:
    GOLDEN.write_text(BASELINE.to_json(), encoding="utf-8")


if __name__ == "__main__":
    main()
