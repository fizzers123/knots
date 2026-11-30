"""AN-074: the bounded pattern of a bank's ``forbidden_literal`` rule. It is checked when
the rules load, it means what Python's ``re`` means (a differential test), it reads a
literal in linear time, and each refusal has the three-part message of the paved road."""

import random
import re
import time
from pathlib import Path

import pytest
from knots.lint._pattern import MAX_POSITIONS, PATTERN_EXAMPLE
from knots.lint.bank import BoundedPattern, PatternError, PatternRefusal, bounded_pattern

ROOT = Path(__file__).resolve().parents[4]
R = PatternRefusal


@pytest.mark.parametrize(
    ("pattern", "text", "found"),
    [
        ("corp", "a.corp.example", True),
        ("corp", "a.example", False),
        (r"\.corp\.example$", "srv01.corp.example", True),
        (r"\.corp\.example$", "srv01.corp.example\n", True),
        (r"\.corp\.example$", "srv01.corp.example.org", False),
        (r"^jdbc:", "jdbc:postgresql://db", True),
        (r"^jdbc:", " jdbc:", False),
        (r"[A-Z]{2}[0-9]{2}[ ]?[0-9]{4}[ ]?[0-9]{4}", "CH93 0076 2011 6238 5295 7", True),
        (r"(?:pass|pwd)=[^&]+", "user=a&pwd=x", True),
        (r"a.c", "a\nc", False),
        (r"a[^b]c", "a\nc", True),
        (r"\d+\.\d+", "v12.3", True),
        (r"\w+@\w+", "@@", False),
    ],
)
def test_the_dialect_finds_what_re_finds(pattern: str, text: str, *, found: bool) -> None:
    assert bounded_pattern(pattern).search(text) is found
    assert (re.search(pattern, text) is not None) is found


def test_ignore_case_is_a_field_not_an_inline_flag() -> None:
    assert bounded_pattern("internal-only", ignore_case=True).search("INTERNAL-ONLY build")
    assert not bounded_pattern("internal-only").search("INTERNAL-ONLY build")
    with pytest.raises(PatternError) as refused:
        bounded_pattern("(?i)internal")
    assert refused.value.reason is R.GROUP_CONSTRUCT


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("x" * 257, R.TOO_LONG),
        (r"(a)\1", R.BACKREFERENCE),
        (r"(?:a)(?P=x)", R.BACKREFERENCE),
        (r"a(?=b)", R.LOOKAROUND),
        (r"a(?!b)", R.LOOKAROUND),
        (r"(?<=a)b", R.LOOKAROUND),
        (r"(?<!a)b", R.LOOKAROUND),
        (r"(?P<name>a)", R.GROUP_CONSTRUCT),
        (r"(?i)a", R.GROUP_CONSTRUCT),
        (r"(a+)+b", R.NESTED_QUANTIFIER),
        (r"(?:a*)*", R.NESTED_QUANTIFIER),
        (r"(?:(?:ab)+c)+", R.NESTED_QUANTIFIER),
        (r"a**", R.NESTED_QUANTIFIER),
        (r"a{2}{3}", R.NESTED_QUANTIFIER),
        (r"*a", R.NESTED_QUANTIFIER),
        (r"a+?", R.LAZY_OR_POSSESSIVE),
        (r"a*+", R.LAZY_OR_POSSESSIVE),
        (r"a{51}", R.REPEAT_TOO_LARGE),
        (r"a{3,2}", R.REPEAT_TOO_LARGE),
        (r"a{0}", R.REPEAT_TOO_LARGE),
        (r"[ab]{50}[cd]{50}[ef]{50}[gh]{50}[ij]{50}[kl]{50}", R.TOO_MANY_POSITIONS),
        (r"a^b", R.ANCHOR_POSITION),
        (r"a$b", R.ANCHOR_POSITION),
        (r"^a|b", R.ANCHOR_POSITION),
        (r"a*", R.MATCHES_EMPTY),
        (r"(?:a|)", R.MATCHES_EMPTY),
        (r"^", R.MATCHES_EMPTY),
        (r"\bword", R.UNSUPPORTED_ESCAPE),
        (r"\x41", R.UNSUPPORTED_ESCAPE),
        (r"a{x}", R.UNSUPPORTED_ESCAPE),
        (r"a}", R.UNSUPPORTED_ESCAPE),
        (r"a]", R.UNSUPPORTED_ESCAPE),
        (r"(ab", R.UNBALANCED),
        (r"ab)", R.UNBALANCED),
        ("ab\\", R.UNBALANCED),
        (r"[z-a]", R.BAD_CLASS),
        (r"[]", R.BAD_CLASS),
        (r"[a[b]]", R.BAD_CLASS),
        (r"[a--b]", R.BAD_CLASS),
        (r"[\d-z]", R.BAD_CLASS),
        ("(" * 17 + "a" + ")" * 17, R.TOO_DEEP),
    ],
)
def test_a_pattern_outside_the_dialect_is_refused_at_load(
    pattern: str, reason: PatternRefusal
) -> None:
    with pytest.raises(PatternError) as refused:
        bounded_pattern(pattern)
    assert refused.value.reason is reason


def test_a_refusal_says_what_is_wrong_what_to_write_and_where_a_good_example_is() -> None:
    with pytest.raises(PatternError) as refused:
        bounded_pattern(r"(?:secret[a-z]+)+")
    error = refused.value
    assert error.message.startswith("A quantifier applies to something")
    assert "at character" in error.message
    assert "(?:ab)+" in error.fix
    assert error.example == PATTERN_EXAMPLE
    assert (ROOT / error.example).is_file()
    assert "secret" not in error.message
    assert "secret" not in error.fix


@pytest.mark.parametrize("reason", list(PatternRefusal))
def test_every_refusal_has_its_three_parts(reason: PatternRefusal) -> None:
    error = PatternError(reason, 0)
    assert error.message
    assert error.fix
    assert error.example == PATTERN_EXAMPLE


ATOMS = ("a", "b", ".", "[ab]", "[^a]", r"\d", r"\.", "[a-c1]", r"\s", r"\W", "-")
TEXT_CHARS = "ab.c1 -\nB"


def _atom(rng: random.Random, depth: int) -> tuple[str, bool]:
    if depth < 2 and rng.random() < 0.25:
        inner, quantified = _alternation(rng, depth + 1)
        return f"(?:{inner})", quantified
    return rng.choice(ATOMS), False


def _piece(rng: random.Random, depth: int) -> tuple[str, bool]:
    atom, quantified = _atom(rng, depth)
    if quantified or rng.random() < 0.5:
        return atom, quantified
    quantifier = rng.choice(("?", "*", "+", "{2}", "{1,3}", "{0,2}", "{2,}"))
    return atom + quantifier, True


def _concatenation(rng: random.Random, depth: int) -> tuple[str, bool]:
    pieces = [_piece(rng, depth) for _ in range(rng.randint(1, 4))]
    return "".join(p for p, _ in pieces), any(q for _, q in pieces)


def _alternation(rng: random.Random, depth: int) -> tuple[str, bool]:
    options = [_concatenation(rng, depth) for _ in range(rng.choice((1, 1, 2, 3)))]
    return "|".join(o for o, _ in options), any(q for _, q in options)


def _pattern(rng: random.Random) -> str:
    body, _ = _alternation(rng, 0)
    if rng.random() < 0.3:
        body = f"(?:{body})"
        body = ("^" if rng.random() < 0.5 else "") + body + ("$" if rng.random() < 0.5 else "")
    return body


def _compiled_or_none(source: str) -> BoundedPattern | None:
    """The pattern, or ``None`` when the dialect refuses it for its length or for matching
    the empty string (the only refusals a generated pattern can meet)."""
    try:
        return bounded_pattern(source)
    except PatternError as error:
        refusal = error.reason
    if refusal is R.TOO_LONG:
        assert len(source) > 256
    else:
        assert refusal is R.MATCHES_EMPTY, source
        assert re.search(source, "") is not None
    return None


def test_the_matcher_agrees_with_re_on_random_patterns_and_texts() -> None:
    rng = random.Random(74)  # noqa: S311 - a fixed sequence of test patterns
    compared = 0
    for _ in range(1500):
        source = _pattern(rng)
        pattern = _compiled_or_none(source)
        if pattern is None:
            continue
        expected = re.compile(source)
        for _ in range(8):
            text = "".join(rng.choice(TEXT_CHARS) for _ in range(rng.randint(0, 12)))
            assert pattern.search(text) is (expected.search(text) is not None), (source, text)
            compared += 1
    assert compared > 6000


def test_ignore_case_agrees_with_re_on_ascii() -> None:
    rng = random.Random(7)  # noqa: S311 - a fixed sequence of test patterns
    for _ in range(400):
        source = _pattern(rng)
        try:
            pattern = bounded_pattern(source, ignore_case=True)
        except PatternError:
            continue
        expected = re.compile(source, re.IGNORECASE)
        for _ in range(6):
            text = "".join(rng.choice("aAbB.c1 C") for _ in range(rng.randint(0, 10)))
            assert pattern.search(text) is (expected.search(text) is not None), (source, text)


@pytest.mark.parametrize(
    "source",
    [
        r"\w+\w+\w+\w+x",
        r"(?:a|aa)+b",
        r"a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaab",
        r"[a-z0-9]{1,50}[a-z0-9]{1,50}[a-z0-9]{1,50}!",
    ],
)
def test_a_pattern_that_backtracks_in_re_reads_a_long_literal_in_linear_time(
    source: str,
) -> None:
    pattern = bounded_pattern(source)
    text = "a" * 64 * 1024
    started = time.perf_counter()
    assert pattern.search(text) is False
    assert time.perf_counter() - started < 5.0


def test_the_largest_pattern_still_compiles() -> None:
    pattern = bounded_pattern("[ab]{50}" * 5 + "[ab]{6}")
    assert pattern.positions == MAX_POSITIONS
