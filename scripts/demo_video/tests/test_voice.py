"""The voice's pinned downloads (OS-015), checked without the network: nothing here fetches."""

import hashlib
from pathlib import Path

import pytest
import voice

FULL_SHA = 64
FULL_COMMIT = 40


def test_every_download_is_pinned_to_a_commit_over_https() -> None:
    assert len(voice.VOICE_COMMIT) == FULL_COMMIT
    assert len(voice.CMUDICT_COMMIT) == FULL_COMMIT
    for pinned in voice.PINNED:
        assert pinned.url.startswith("https://")
        assert voice.VOICE_COMMIT in pinned.url or voice.CMUDICT_COMMIT in pinned.url
        assert len(pinned.sha256) == FULL_SHA
        assert pinned.size > 0


def test_the_cache_is_git_ignored_var() -> None:
    assert voice.CACHE.relative_to(voice.ROOT).parts[0] == "var"


def test_the_voices_model_card_and_licence_come_along() -> None:
    names = {pinned.name for pinned in voice.PINNED}
    assert {"MODEL_CARD", "cmudict.LICENSE"} <= names


def _pinned_for(path: Path) -> voice.Pinned:
    data = path.read_bytes()
    return voice.Pinned(
        path.name, "https://example.invalid/x", len(data), hashlib.sha256(data).hexdigest()
    )


def test_a_cached_file_is_kept_only_with_its_size_and_digest(tmp_path: Path) -> None:
    good = tmp_path / "model.onnx"
    good.write_bytes(b"weights")
    pinned = _pinned_for(good)
    assert voice.is_cached(tmp_path, pinned)
    good.write_bytes(b"weightz")
    assert not voice.is_cached(tmp_path, pinned)
    with pytest.raises(voice.ChecksumError, match="sha256"):
        voice.verify(good, pinned)
    good.write_bytes(b"weights!")
    with pytest.raises(voice.ChecksumError, match="8 bytes, pinned 7"):
        voice.verify(good, pinned)
    assert not voice.is_cached(tmp_path / "empty", pinned)


def test_fetch_downloads_nothing_when_the_cache_is_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pinned = []
    for name in ("a.onnx", "b.json"):
        path = tmp_path / name
        path.write_bytes(name.encode())
        pinned.append(_pinned_for(path))
    monkeypatch.setattr(voice, "PINNED", tuple(pinned))

    def refuse(_pinned: voice.Pinned, _cache: Path) -> Path:
        raise AssertionError("no download expected")

    monkeypatch.setattr(voice, "download", refuse)
    assert voice.fetch(tmp_path) == []


def test_only_https_is_downloaded(tmp_path: Path) -> None:
    plain = voice.Pinned("x", "http://example.invalid/x", 1, "0" * FULL_SHA)
    with pytest.raises(ValueError, match="only https"):
        voice.download(plain, tmp_path)
