"""The narration step (OS-015) with a stand-in for the voice: the model is never loaded
here, so the tests run offline without ``var/cache/demo-voice``."""

import json
import wave
from collections.abc import Mapping, Sequence
from pathlib import Path

import narrate
import numpy as np
import phonemes
import pytest
from numpy.typing import NDArray
from pydantic import ValidationError

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAMPLE_RATE = 22_050
SECONDS_PER_ID = 0.01


class FakeVoice:
    """Speaks a tone of 10 ms per input id, and remembers what it was asked."""

    def __init__(self) -> None:
        self.calls: list[list[int]] = []

    def run(
        self, output_names: None, input_feed: Mapping[str, NDArray[np.int64] | NDArray[np.float32]]
    ) -> Sequence[NDArray[np.float32]]:
        ids = [int(value) for value in input_feed["input"][0]]
        assert int(input_feed["input_lengths"][0]) == len(ids)
        assert output_names is None
        self.calls.append(ids)
        length = round(len(ids) * SECONDS_PER_ID * SAMPLE_RATE)
        tone = 0.2 * np.sin(np.arange(length, dtype=np.float32) / 7)
        return [tone.astype(np.float32).reshape(1, 1, 1, -1)]


def _config() -> narrate.VoiceConfig:
    symbols = sorted(phonemes.TRAINED_SYMBOLS)
    return narrate.VoiceConfig.model_validate(
        {
            "audio": {"sample_rate": SAMPLE_RATE, "quality": "high"},
            "inference": {"noise_scale": 0.667, "length_scale": 1, "noise_w": 0.333},
            "phoneme_id_map": {symbol: [index] for index, symbol in enumerate(symbols)},
        }
    )


def _dictionary() -> dict[str, tuple[str, ...]]:
    lines = (FIXTURES / "cmudict-narration.dict").read_text(encoding="utf-8").splitlines()
    return phonemes.parse_cmudict(lines)


def test_ids_follow_piper_begin_pad_between_end() -> None:
    id_map = {"^": [1], "_": [0], "$": [2], "a": [5], "b": [6]}
    assert narrate.phoneme_ids("ab", id_map) == [1, 0, 5, 0, 6, 0, 2]
    with pytest.raises(ValueError, match="no symbol 'c'"):
        narrate.phoneme_ids("c", id_map)


def test_a_line_is_spoken_sentence_by_sentence() -> None:
    assert narrate.sentences("Four eyes. Then once!  Done?") == [
        "Four eyes.",
        "Then once!",
        "Done?",
    ]


def test_the_storyboard_is_narrated_into_one_wav_per_scene(tmp_path: Path) -> None:
    storyboard = narrate.Storyboard.model_validate_json(narrate.STORYBOARD.read_text())
    fake = FakeVoice()
    result = narrate.narrate(storyboard, fake, _config(), _dictionary(), tmp_path)
    assert [line.id for line in result.lines] == [scene.id for scene in storyboard.scenes]
    written = json.loads((tmp_path / "narration.json").read_text())
    assert written["sampleRate"] == SAMPLE_RATE
    for line in result.lines:
        with wave.open(str(tmp_path / line.file), "rb") as audio:
            assert audio.getnchannels() == 1
            assert audio.getsampwidth() == 2
            assert audio.getframerate() == SAMPLE_RATE
            assert audio.getnframes() / SAMPLE_RATE == pytest.approx(line.seconds, abs=1e-3)
    sentence_count = sum(len(narrate.sentences(scene.narration)) for scene in storyboard.scenes)
    assert len(fake.calls) == sentence_count


def test_a_line_is_levelled_to_a_common_peak() -> None:
    audio = narrate.line_audio(FakeVoice(), _config(), "Four eyes.", _dictionary(), {})
    assert float(np.max(np.abs(audio))) == pytest.approx(narrate.PEAK, rel=1e-4)


def test_an_unknown_word_stops_the_narration_and_names_the_lexicon(tmp_path: Path) -> None:
    storyboard = narrate.Storyboard.model_validate(
        {"scenes": [{"id": "end", "caption": "c", "narration": "Zorp is live."}], "lexicon": {}}
    )
    with pytest.raises(phonemes.UnknownWordError, match="lexicon: zorp"):
        narrate.narrate(storyboard, FakeVoice(), _config(), _dictionary(), tmp_path)
    assert not (tmp_path / "narration.json").exists()


def test_a_line_with_digits_is_refused_before_it_is_spoken() -> None:
    with pytest.raises(ValidationError):
        narrate.Storyboard.model_validate(
            {"scenes": [{"id": "end", "caption": "c", "narration": "Rule 88."}], "lexicon": {}}
        )
