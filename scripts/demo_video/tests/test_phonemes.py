# ruff: noqa: RUF001 - the IPA phoneme symbols are the voice's data, not look-alikes
"""The narration's phonemes (OS-015), offline: ``fixtures/cmudict-narration.dict`` holds the
CMUdict lines (verbatim, BSD-2-Clause, ``fixtures/cmudict.LICENSE``) of every word the
storyboard speaks, plus a few that show the mapping's rules."""

import json
from pathlib import Path

import phonemes
import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
STORYBOARD = Path(__file__).resolve().parents[3] / "e2e" / "operators" / "video" / "storyboard.json"


@pytest.fixture(scope="module")
def dictionary() -> dict[str, tuple[str, ...]]:
    lines = (FIXTURES / "cmudict-narration.dict").read_text(encoding="utf-8").splitlines()
    return phonemes.parse_cmudict(lines)


def _storyboard() -> tuple[list[str], dict[str, str]]:
    data = json.loads(STORYBOARD.read_text())
    lines = [str(scene["narration"]) for scene in data["scenes"]]
    lexicon = {str(word): str(entry) for word, entry in data["lexicon"].items()}
    return lines, lexicon


def test_the_fixture_keeps_cmudicts_notice() -> None:
    notice = (FIXTURES / "cmudict.LICENSE").read_text()
    assert "Carnegie Mellon University" in notice
    assert "Redistribution and use in source and binary forms" in notice


def test_cmudict_lines_keep_the_first_pronunciation_only() -> None:
    entries = phonemes.parse_cmudict(
        ["live L AY1 V", "live(2) L IH1 V", "# a comment", "", "rule R UW1 L # note"]
    )
    assert entries == {"live": ("L", "AY1", "V"), "rule": ("R", "UW1", "L")}


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("hello", "həlˈəʊ"),
        ("world", "wˈɜːld"),
        ("car", "kˈɑː"),
        ("care", "kˈeə"),
        ("very", "vˈɛɹi"),
        ("here", "hˈɪə"),
        ("mail", "mˈeɪl"),
        ("action", "ˈakʃən"),
        ("knots", "nˈɒts"),
    ],
)
def test_words_take_the_voices_british_espeak_form(
    dictionary: dict[str, tuple[str, ...]], word: str, expected: str
) -> None:
    assert phonemes.espeak_word(dictionary[word]) == expected


def test_function_words_lose_their_stress(dictionary: dict[str, tuple[str, ...]]) -> None:
    assert phonemes.phonemize("This is it.", dictionary, {}) == "ðˈɪs ɪz ɪt."


def test_punctuation_stays_with_its_word(dictionary: dict[str, tuple[str, ...]]) -> None:
    said = phonemes.phonemize("Containment. Four eyes, once.", dictionary, {})
    assert said == "kəntˈeɪnmənt. fˈɔː ˈaɪz, wˈʌns."


def test_the_lexicon_spells_what_cmudict_lacks(dictionary: dict[str, tuple[str, ...]]) -> None:
    assert phonemes.phonemize("FINMA", dictionary, {"finma": "F IH1 N M AH0"}) == "fˈɪnmə"
    with pytest.raises(phonemes.UnknownWordError, match="'finma'"):
        phonemes.phonemize("FINMA", dictionary, {})


def test_every_line_of_the_storyboard_is_known_and_spoken_in_trained_symbols(
    dictionary: dict[str, tuple[str, ...]],
) -> None:
    lines, lexicon = _storyboard()
    assert phonemes.unknown_words(lines, dictionary, lexicon) == []
    for line in lines:
        said = phonemes.phonemize(line, dictionary, lexicon)
        assert set(said) <= phonemes.TRAINED_SYMBOLS


def test_the_mapping_never_emits_an_untrained_symbol() -> None:
    emitted = (
        set("".join(phonemes.CONSONANTS.values()))
        | set("".join(phonemes.VOWELS.values()))
        | set("".join(phonemes.UNSTRESSED_VOWELS.values()))
        | set("".join(phonemes.BEFORE_SILENT_R.values()))
        | set("".join(phonemes.STRESS_MARKS.values()))
    )
    assert emitted <= phonemes.TRAINED_SYMBOLS
    assert not {"æ", "ɚ", "o", "ɾ"} & phonemes.TRAINED_SYMBOLS


def test_unknown_words_are_listed_once_in_order(dictionary: dict[str, tuple[str, ...]]) -> None:
    missing = phonemes.unknown_words(["Zorp the blarg, zorp."], dictionary, {})
    assert missing == ["zorp", "blarg"]


def test_a_phone_that_is_not_arpabet_is_refused() -> None:
    with pytest.raises(ValueError, match="not an ARPAbet phone"):
        phonemes.espeak_word(("K", "QQ1"))
