"""Fetch the pinned Semgrep registry packs and verify their SHA-256 (VS-040 review L4).

    python3 scripts/security/fetch_semgrep_packs.py [DEST]   (default DEST: vendor/semgrep)

The packs (Semgrep Rules License v1.0, internal use) are not committed; their hashes
are (``semgrep-packs.sha256``). A pack already in DEST with the right hash is used as is,
so an air-gapped runner mirrors the files into DEST once and never downloads. A changed
pack fails the scan until a reviewer updates the hash. Standard library only, so it runs
inside the Semgrep image.
"""

import hashlib
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path

PACKS = Path(__file__).with_name("semgrep-packs.sha256")
REGISTRY = "https://semgrep.dev/c/p/{name}"

Fetch = Callable[[str], bytes]


def pinned(text: str) -> list[tuple[str, str]]:
    """``(sha256, pack)`` pairs from the hash file; blank lines and comments ignored."""
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or len(parts[0]) != 64 or not parts[1].isidentifier():
            raise ValueError(f"malformed line in {PACKS.name}: {line!r}")
        digest, name = parts
        pairs.append((digest, name))
    return pairs


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("packs are only fetched over https")
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - https only
        data: bytes = response.read()
    return data


def sync(dest: Path, packs: list[tuple[str, str]], fetch: Fetch | None = None) -> list[Path]:
    """Make DEST hold exactly the pinned packs. Raises ``ValueError`` on a hash mismatch."""
    fetch = fetch or download
    dest.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for digest, name in packs:
        target = dest / f"{name}.yml"
        if not (target.exists() and sha256(target.read_bytes()) == digest):
            data = fetch(REGISTRY.format(name=name))
            if sha256(data) != digest:
                raise ValueError(
                    f"Semgrep pack {name} changed upstream (sha256 {sha256(data)}); review the "
                    f"rule changes, then update {PACKS.name}"
                )
            target.write_bytes(data)
        paths.append(target)
    return paths


def main(argv: list[str]) -> int:
    dest = Path(argv[1]) if len(argv) > 1 else Path("vendor/semgrep")
    try:
        paths = sync(dest, pinned(PACKS.read_text(encoding="utf-8")))
    except (ValueError, OSError) as error:
        sys.stderr.write(f"fetch_semgrep_packs: {error}\n")
        return 1
    sys.stdout.write("".join(f"verified {path}\n" for path in paths))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
