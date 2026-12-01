# ruff: noqa: RUF001 - the IPA phoneme symbols are the voice's data, not look-alikes
"""Phonemes for the narration's voice (OS-015), without espeak-ng.

The voice (``voice.py``) was trained on espeak-ng's British English ("en") phonemes. espeak-ng
is GPL-3.0, so KNOTS never runs it: each word's pronunciation comes from CMUdict (ARPAbet,
BSD-2-Clause) and is spelled in that phoneme set here. The voice's embedding table shows
which symbols it was trained on (``TRAINED_SYMBOLS``: the rows that moved away from their
initial values; æ, ɚ, o and ɾ of American espeak never did), and this mapping emits no
other symbol. A word that is neither in the dictionary nor in the storyboard's lexicon
stops the narration: the voice never guesses.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Final

TRAINED_SYMBOLS: Final = frozenset(" !,.:;?_^$abdefhijklmnprstuvwxzðŋɐɑɒɔəɛɜɡɪɹʃʊʌʒˈˌːθ")
"""The symbols of the voice whose embeddings were trained: in ``ljspeech-high``'s table these
rows have norms of 0.6 to 1.5, every other row stays near its initial 0.07."""

CONSONANTS: Final[Mapping[str, str]] = {
    "B": "b",
    "CH": "tʃ",
    "D": "d",
    "DH": "ð",
    "F": "f",
    "G": "ɡ",
    "HH": "h",
    "JH": "dʒ",
    "K": "k",
    "L": "l",
    "M": "m",
    "N": "n",
    "NG": "ŋ",
    "P": "p",
    "R": "ɹ",
    "S": "s",
    "SH": "ʃ",
    "T": "t",
    "TH": "θ",
    "V": "v",
    "W": "w",
    "Y": "j",
    "Z": "z",
    "ZH": "ʒ",
}

VOWELS: Final[Mapping[str, str]] = {
    "AA": "ɒ",
    "AE": "a",
    "AH": "ʌ",
    "AO": "ɔː",
    "AW": "aʊ",
    "AY": "aɪ",
    "EH": "ɛ",
    "ER": "ɜː",
    "EY": "eɪ",
    "IH": "ɪ",
    "IY": "iː",
    "OW": "əʊ",
    "OY": "ɔɪ",
    "UH": "ʊ",
    "UW": "uː",
}

UNSTRESSED_VOWELS: Final[Mapping[str, str]] = {"AH": "ə", "ER": "ə", "IY": "i"}
"""British espeak's weak forms: commA, lettER and happY."""

BEFORE_SILENT_R: Final[Mapping[str, str]] = {
    "AA": "ɑː",
    "AO": "ɔː",
    "AY": "aɪə",
    "EH": "eə",
    "IH": "ɪə",
    "IY": "ɪə",
    "UH": "ʊə",
    "UW": "ʊə",
}
"""Non-rhotic English: a vowel before an R that is not followed by a vowel."""

STRESS_MARKS: Final[Mapping[str, str]] = {"0": "", "1": "ˈ", "2": "ˌ"}

FUNCTION_WORDS: Final = frozenset(
    {
        "a",
        "an",
        "and",
        "at",
        "for",
        "from",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "so",
        "than",
        "that",
        "the",
        "then",
        "to",
        "with",
    }
)
"""Words espeak reads without stress inside a sentence."""

TOKEN: Final = re.compile(r"[A-Za-z']+|[,.:;?!]")
PUNCTUATION: Final = frozenset(",.:;?!")


class UnknownWordError(LookupError):
    """A word of the narration is in neither the dictionary nor the lexicon."""


def parse_cmudict(lines: Iterable[str]) -> dict[str, tuple[str, ...]]:
    """CMUdict's ``word PH ON EMES`` lines; the first pronunciation of each word wins,
    variants (``word(2)``) and ``#`` comments are skipped."""
    entries: dict[str, tuple[str, ...]] = {}
    for line in lines:
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        word, *phones = text.split()
        if "(" in word or not phones:
            continue
        entries.setdefault(word.lower(), tuple(phones))
    return entries


def _base_and_stress(phone: str) -> tuple[str, str]:
    if phone[-1:].isdigit():
        return phone[:-1], phone[-1]
    return phone, ""


def is_vowel(phone: str) -> bool:
    return _base_and_stress(phone)[0] in VOWELS


def _vowel(base: str, stress: str, before_silent_r: bool) -> str:
    if before_silent_r and base in BEFORE_SILENT_R:
        return BEFORE_SILENT_R[base]
    if stress == "0" and base in UNSTRESSED_VOWELS:
        return UNSTRESSED_VOWELS[base]
    return VOWELS[base]


def espeak_word(phones: Sequence[str], *, stressed: bool = True) -> str:
    """One word's ARPAbet in the voice's phonemes: the stress mark before its vowel, and an
    R only where a vowel follows it."""
    out: list[str] = []
    for index, phone in enumerate(phones):
        base, stress = _base_and_stress(phone)
        following = phones[index + 1] if index + 1 < len(phones) else ""
        if base == "R":
            if following and is_vowel(following):
                out.append("ɹ")
            continue
        if base in CONSONANTS:
            out.append(CONSONANTS[base])
            continue
        if base not in VOWELS:
            raise ValueError(f"not an ARPAbet phone: {phone}")
        r_follows = _base_and_stress(following)[0] == "R"
        after_r = phones[index + 2] if index + 2 < len(phones) else ""
        silent_r = r_follows and not (after_r and is_vowel(after_r))
        mark = STRESS_MARKS.get(stress, "") if stressed else ""
        out.append(mark + _vowel(base, stress, silent_r))
    return "".join(out)


def phonemize(
    text: str,
    dictionary: Mapping[str, Sequence[str]],
    lexicon: Mapping[str, str],
) -> str:
    """A line in the voice's phonemes: words separated by spaces, punctuation kept."""
    parts: list[str] = []
    for token in TOKEN.findall(text):
        if token in PUNCTUATION:
            if parts:
                parts[-1] += token
            continue
        word = token.lower()
        phones = tuple(lexicon[word].split()) if word in lexicon else dictionary.get(word)
        if phones is None:
            raise UnknownWordError(f"no pronunciation for the word {word!r}")
        parts.append(espeak_word(phones, stressed=word not in FUNCTION_WORDS))
    phonemes = " ".join(parts)
    untrained = sorted(set(phonemes) - TRAINED_SYMBOLS)
    if untrained:
        raise ValueError(f"symbols the voice was not trained on: {untrained}")
    return phonemes


def unknown_words(
    lines: Iterable[str], dictionary: Mapping[str, Sequence[str]], lexicon: Mapping[str, str]
) -> list[str]:
    """Every word of the lines that would stop the narration, in order, once each."""
    missing: list[str] = []
    for line in lines:
        for token in TOKEN.findall(line):
            word = token.lower()
            if token in PUNCTUATION or word in lexicon or word in dictionary:
                continue
            if word not in missing:
                missing.append(word)
    return missing
