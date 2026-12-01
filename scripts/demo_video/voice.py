"""The narration's voice and pronouncing dictionary (OS-015): pinned downloads into a
git-ignored cache, for ``make demo-video`` only.

Nothing of this runs in the product, in ``make check`` or in CI. ``fetch`` downloads each
file once from its pinned URL (a fixed commit, never a branch), checks its size and
SHA-256, and refuses a mismatch; ``narrate.py`` then works offline from the cache.

Provenance (checked 2026-11-30, at the pinned commits):

- Voice: "LJSpeech (high)" for Piper, ``en_US-ljspeech-high.onnx`` and its config, by Bryce
  Beattie, from the Hugging Face repository ``rhasspy/piper-voices``. Its MODEL_CARD (fetched
  beside it) gives the dataset licence as public domain and says "Trained from scratch";
  the author's page (brycebeattie.com/files/tts) says "Trained from scratch for 2000 epochs
  on high quality settings using the LJ Speech dataset", "License: public domain" and "Feel
  free to use these for any legal and ethical purpose". No base checkpoint: the model's
  embedding table agrees, since the symbols that only American espeak emits (æ, ɚ, o, ɾ),
  which a model fine-tuned from the en-us lessac voice would have trained, are untouched.
- Dataset: The LJ Speech Dataset 1.1 (keithito.com/LJ-Speech-Dataset), "License: Public
  Domain": LibriVox recordings (public domain) of texts in the public domain.
- Pronouncing dictionary: CMUdict, ``cmudict.dict`` and its ``LICENSE`` (BSD-2-Clause,
  Copyright (C) 1993-2015 Carnegie Mellon University), from github.com/cmusphinx/cmudict.
- Engine: ONNX Runtime (MIT), from ``uv.lock``. No piper binary and no espeak-ng (GPL-3.0).
"""

import argparse
import hashlib
import sys
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[2]
CACHE: Final = ROOT / "var" / "cache" / "demo-voice"

VOICE_COMMIT: Final = "a2a2ad2739cb8a08e4fca97d6d08cd635d8333b7"
VOICE_BASE: Final = (
    f"https://huggingface.co/rhasspy/piper-voices/resolve/{VOICE_COMMIT}/en/en_US/ljspeech/high"
)
CMUDICT_COMMIT: Final = "74790861f652b15e4ac49015a90074ad62a27690"
CMUDICT_BASE: Final = f"https://raw.githubusercontent.com/cmusphinx/cmudict/{CMUDICT_COMMIT}"

CHUNK_BYTES: Final = 1 << 20
TIMEOUT_SECONDS: Final = 60


@dataclass(frozen=True)
class Pinned:
    name: str
    url: str
    size: int
    sha256: str


MODEL: Final = Pinned(
    "en_US-ljspeech-high.onnx",
    f"{VOICE_BASE}/en_US-ljspeech-high.onnx",
    114_199_011,
    "5d4f08ba6a2a48c44592eed3ce56bf85e9de3dd4e20df90541ae68a8310c029a",
)
CONFIG: Final = Pinned(
    "en_US-ljspeech-high.onnx.json",
    f"{VOICE_BASE}/en_US-ljspeech-high.onnx.json",
    4_970,
    "7e1f4634af596d83cca997fb7a931ba80b70f8a316a2655ee69c55365e0ace14",
)
MODEL_CARD: Final = Pinned(
    "MODEL_CARD",
    f"{VOICE_BASE}/MODEL_CARD",
    513,
    "289f7421072d689a3d91f6c632f486af46f9b8b04417536104a4ea667b8a394b",
)
CMUDICT: Final = Pinned(
    "cmudict.dict",
    f"{CMUDICT_BASE}/cmudict.dict",
    3_618_488,
    "81917843c7f44ce2b094ac63873c2c7a4cf802040792c455ba3ca406891c3d22",
)
CMUDICT_LICENSE: Final = Pinned(
    "cmudict.LICENSE",
    f"{CMUDICT_BASE}/LICENSE",
    1_754,
    "bd4ce8e44170a5f9f481310ca85c51de3c4f851a65e679b40e603b143bd3542a",
)
PINNED: Final = (MODEL, CONFIG, MODEL_CARD, CMUDICT, CMUDICT_LICENSE)


class ChecksumError(Exception):
    """A download whose size or SHA-256 is not the pinned one; the file is not kept."""


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_BYTES):
            sha.update(chunk)
    return sha.hexdigest()


def verify(path: Path, pinned: Pinned) -> None:
    size = path.stat().st_size
    if size != pinned.size:
        raise ChecksumError(f"{pinned.name}: {size} bytes, pinned {pinned.size}")
    found = digest(path)
    if found != pinned.sha256:
        raise ChecksumError(f"{pinned.name}: sha256 {found}, pinned {pinned.sha256}")


def is_cached(cache: Path, pinned: Pinned) -> bool:
    path = cache / pinned.name
    if not path.is_file():
        return False
    try:
        verify(path, pinned)
    except ChecksumError:
        return False
    return True


def download(pinned: Pinned, cache: Path) -> Path:
    """The pinned file in the cache: written to a partial file, checked, then renamed."""
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / pinned.name
    partial = cache / f"{pinned.name}.part"
    if not pinned.url.startswith("https://"):
        raise ValueError(f"{pinned.name}: only https downloads")
    request = urllib.request.Request(pinned.url, headers={"User-Agent": "knots-demo-video"})  # noqa: S310 - a pinned https URL, checked above
    with (
        urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response,  # noqa: S310 - a pinned https URL, checked above
        partial.open("wb") as out,
    ):
        while chunk := response.read(CHUNK_BYTES):
            out.write(chunk)
    try:
        verify(partial, pinned)
    except ChecksumError:
        partial.unlink()
        raise
    partial.replace(target)
    return target


def fetch(cache: Path) -> list[str]:
    """Every pinned file in the cache; returns the names it had to download."""
    fetched: list[str] = []
    for pinned in PINNED:
        if not is_cached(cache, pinned):
            download(pinned, cache)
            fetched.append(pinned.name)
    return fetched


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("command", choices=["fetch"])
    parser.add_argument("--cache", type=Path, default=CACHE)
    args = parser.parse_args(argv)
    cache: Path = args.cache
    fetched = fetch(cache)
    shown = cache.relative_to(ROOT) if cache.is_relative_to(ROOT) else cache
    sys.stdout.write(
        f"demo voice: {len(PINNED)} pinned files in {shown}, {len(fetched)} downloaded\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
