"""Resolve append-only conflicts by keeping both sides (ours, then theirs)."""

import re
import sys
from pathlib import Path

CONFLICT = re.compile(r"<<<<<<< [^\n]*\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n", flags=re.S)


def main(paths: list[str]) -> None:
    for name in paths:
        path = Path(name)
        text = path.read_text(encoding="utf-8")
        path.write_text(CONFLICT.sub(lambda m: m.group(1) + m.group(2), text), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
