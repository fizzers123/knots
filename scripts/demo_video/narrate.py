"""The demo video's narration (OS-015): one WAV per scene, spoken by the pinned voice.

Reads the lines from the storyboard (``e2e/operators/video/storyboard.json``), turns each
into the voice's phonemes (``phonemes.py``, CMUdict and the storyboard's lexicon), runs the
voice with ONNX Runtime on the CPU, and writes ``var/demo-video/narration/<scene>.wav``
(16-bit mono) and ``narration.json`` with each line's length, which the operator reads so
that every scene lasts as long as its line. Offline: the voice and the dictionary come from
``voice.py``'s cache.
"""

import argparse
import json
import re
import sys
import wave
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, Protocol

import numpy as np
import onnxruntime
import phonemes
import voice
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

ROOT: Final = Path(__file__).resolve().parents[2]
STORYBOARD: Final = ROOT / "e2e" / "operators" / "video" / "storyboard.json"
WORK: Final = ROOT / "var" / "demo-video" / "narration"

BEGIN: Final = "^"
END: Final = "$"
PAD: Final = "_"
SENTENCE: Final = re.compile(r"(?<=[.?!])\s+")
SENTENCE_PAUSE_SECONDS: Final = 0.3
EDGE_SILENCE_SECONDS: Final = 0.05
PEAK: Final = 0.9
INT16_MAX: Final = 32767


class Scene(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=r"^[a-z]+$")
    caption: str = Field(min_length=1)
    narration: str = Field(min_length=1, pattern=r"^[A-Za-z ,.:?!']+$")


class Storyboard(BaseModel):
    """The storyboard file, as ``storyboard.ts`` reads it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scenes: tuple[Scene, ...] = Field(min_length=1)
    lexicon: dict[str, str]


class Inference(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    noise_scale: float
    length_scale: float
    noise_w: float


class Audio(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    sample_rate: int = Field(gt=0)


class VoiceConfig(BaseModel):
    """The voice's ``.onnx.json``: its sample rate, its scales and its symbol ids."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    audio: Audio
    inference: Inference
    phoneme_id_map: dict[str, list[int]]


class Line(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    file: str
    seconds: float = Field(gt=0)


class Narration(BaseModel):
    """``narration.json``: what the operator reads (``e2e/operators/video/narration.ts``)."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    sample_rate: int = Field(alias="sampleRate", gt=0)
    lines: tuple[Line, ...]


class Model(Protocol):
    """The part of an ONNX Runtime session the voice needs."""

    def run(
        self, output_names: None, input_feed: Mapping[str, NDArray[np.int64] | NDArray[np.float32]]
    ) -> Sequence[NDArray[np.float32]]: ...


def phoneme_ids(text: str, id_map: Mapping[str, Sequence[int]]) -> list[int]:
    """Piper's input: begin, then every symbol followed by the pad, then end."""
    pad = list(id_map[PAD])
    ids = [*id_map[BEGIN], *pad]
    for symbol in text:
        if symbol not in id_map:
            raise ValueError(f"the voice has no symbol {symbol!r}")
        ids.extend(id_map[symbol])
        ids.extend(pad)
    ids.extend(id_map[END])
    return ids


def sentences(line: str) -> list[str]:
    return [part for part in SENTENCE.split(line.strip()) if part]


def speak(model: Model, config: VoiceConfig, text: str) -> NDArray[np.float32]:
    ids = phoneme_ids(text, config.phoneme_id_map)
    scales = config.inference
    outputs = model.run(
        None,
        {
            "input": np.array([ids], dtype=np.int64),
            "input_lengths": np.array([len(ids)], dtype=np.int64),
            "scales": np.array(
                [scales.noise_scale, scales.length_scale, scales.noise_w], dtype=np.float32
            ),
        },
    )
    return np.asarray(outputs[0], dtype=np.float32).reshape(-1)


def silence(seconds: float, sample_rate: int) -> NDArray[np.float32]:
    return np.zeros(round(seconds * sample_rate), dtype=np.float32)


def line_audio(
    model: Model,
    config: VoiceConfig,
    line: str,
    dictionary: Mapping[str, Sequence[str]],
    lexicon: Mapping[str, str],
) -> NDArray[np.float32]:
    """A line, sentence by sentence with a short pause between, at a common peak level."""
    rate = config.audio.sample_rate
    pieces: list[NDArray[np.float32]] = [silence(EDGE_SILENCE_SECONDS, rate)]
    for index, sentence in enumerate(sentences(line)):
        if index > 0:
            pieces.append(silence(SENTENCE_PAUSE_SECONDS, rate))
        pieces.append(speak(model, config, phonemes.phonemize(sentence, dictionary, lexicon)))
    pieces.append(silence(EDGE_SILENCE_SECONDS, rate))
    audio = np.concatenate(pieces)
    peak = float(np.max(np.abs(audio))) if audio.size else 0.0
    if peak == 0.0:
        raise ValueError(f"the voice gave silence for: {line}")
    return (audio * (PEAK / peak)).astype(np.float32)


def write_wav(path: Path, audio: NDArray[np.float32], sample_rate: int) -> float:
    """16-bit mono PCM; returns the length in seconds."""
    samples = np.clip(np.round(audio * INT16_MAX), -INT16_MAX, INT16_MAX).astype("<i2")
    with wave.open(str(path), "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(sample_rate)
        out.writeframes(samples.tobytes())
    return len(samples) / sample_rate


def load_model(path: Path) -> Model:
    options = onnxruntime.SessionOptions()
    options.log_severity_level = 3
    session: Model = onnxruntime.InferenceSession(
        str(path), sess_options=options, providers=["CPUExecutionProvider"]
    )
    return session


def narrate(
    storyboard: Storyboard,
    model: Model,
    config: VoiceConfig,
    dictionary: Mapping[str, Sequence[str]],
    out: Path,
) -> Narration:
    missing = phonemes.unknown_words(
        (scene.narration for scene in storyboard.scenes), dictionary, storyboard.lexicon
    )
    if missing:
        raise phonemes.UnknownWordError(
            f"add these words to the storyboard's lexicon: {', '.join(missing)}"
        )
    out.mkdir(parents=True, exist_ok=True)
    lines: list[Line] = []
    for scene in storyboard.scenes:
        audio = line_audio(model, config, scene.narration, dictionary, storyboard.lexicon)
        file = f"{scene.id}.wav"
        seconds = write_wav(out / file, audio, config.audio.sample_rate)
        lines.append(Line(id=scene.id, file=file, seconds=round(seconds, 3)))
    narration = Narration(sample_rate=config.audio.sample_rate, lines=tuple(lines))
    (out / "narration.json").write_text(
        json.dumps(narration.model_dump(by_alias=True), indent=2) + "\n"
    )
    return narration


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--storyboard", type=Path, default=STORYBOARD)
    parser.add_argument("--cache", type=Path, default=voice.CACHE)
    parser.add_argument("--out", type=Path, default=WORK)
    args = parser.parse_args(argv)
    cache: Path = args.cache
    for pinned in voice.PINNED:
        voice.verify(cache / pinned.name, pinned)
    storyboard = Storyboard.model_validate_json(Path(args.storyboard).read_text())
    config = VoiceConfig.model_validate_json((cache / voice.CONFIG.name).read_text())
    dictionary = phonemes.parse_cmudict(
        (cache / voice.CMUDICT.name).read_text(encoding="utf-8").splitlines()
    )
    narration = narrate(
        storyboard, load_model(cache / voice.MODEL.name), config, dictionary, args.out
    )
    total = sum(line.seconds for line in narration.lines)
    sys.stdout.write(f"narration: {len(narration.lines)} lines, {total:.1f} s of speech\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
