"""The bounded pattern of a bank's ``forbidden_literal`` rule (AN-074).

A pattern is checked when the rule set loads, never while it matches, and it cannot
backtrack at all: it compiles to a Glushkov automaton (one state per character position of
the pattern) that reads each character of a literal once, so matching takes time linear in
the literal for every pattern the dialect admits. No timeout is needed, and the engine
stays pure (no thread, no signal).

The dialect is a small subset of Python's ``re`` that means the same there:
- characters, ``.`` (not a newline), ``\\d \\D \\w \\W \\s \\S``, ``\\t \\n \\r \\f \\v``, an
  escaped punctuation character, and classes ``[a-z0-9_]``, ``[^...]`` of those;
- groups ``(...)`` and ``(?:...)``, alternation ``|``;
- the quantifiers ``? * +`` and ``{m}``, ``{m,}``, ``{m,n}`` with ``n`` at most
  :data:`MAX_REPEAT`, on a character, a class or a group without a quantifier inside;
- ``^`` as the first and ``$`` as the last character of a pattern without a top-level
  ``|``.

Refused, each with the three-part message of the paved road (:class:`PatternError`):
backreferences, lookaround, named groups, inline flags (``ignoreCase`` is a field of the
rule), lazy and possessive quantifiers, a quantifier on a quantifier (nested), a pattern
longer than :data:`MAX_PATTERN_CHARS` or with more than :data:`MAX_POSITIONS` positions
once its repeats are written out, an anchor elsewhere, an escape outside the dialect, and
a pattern that matches the empty string (it would find every literal).
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

MAX_PATTERN_CHARS: Final = 256
MAX_REPEAT: Final = 50
MAX_POSITIONS: Final = 256
MAX_CACHED_CHARS: Final = 4096
MAX_DEPTH: Final = 16
"""Groups inside groups, at most."""
PATTERN_EXAMPLE: Final = "config/lint/rules.yaml"
"""The shipped rules: ``BL-3`` is a bounded pattern."""

_CATEGORIES: Final = frozenset("dDwWsS")
_CONTROL: Final = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v"}
_PUNCTUATION: Final = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ")
_QUANTIFIERS: Final = frozenset("?*+{")


class PatternRefusal(StrEnum):
    TOO_LONG = "pattern_too_long"
    BACKREFERENCE = "pattern_backreference"
    LOOKAROUND = "pattern_lookaround"
    GROUP_CONSTRUCT = "pattern_group_construct"
    NESTED_QUANTIFIER = "pattern_nested_quantifier"
    LAZY_OR_POSSESSIVE = "pattern_lazy_or_possessive"
    REPEAT_TOO_LARGE = "pattern_repeat_too_large"
    TOO_MANY_POSITIONS = "pattern_too_many_positions"
    ANCHOR_POSITION = "pattern_anchor_position"
    MATCHES_EMPTY = "pattern_matches_empty"
    UNSUPPORTED_ESCAPE = "pattern_unsupported_escape"
    UNBALANCED = "pattern_unbalanced"
    BAD_CLASS = "pattern_bad_class"
    TOO_DEEP = "pattern_too_deep"


_TEXTS: Final[dict[PatternRefusal, tuple[str, str]]] = {
    PatternRefusal.TOO_LONG: (
        f"The pattern is longer than {MAX_PATTERN_CHARS} characters.",
        "Split it into several rules, one per thing it finds, each a short pattern.",
    ),
    PatternRefusal.BACKREFERENCE: (
        "The pattern uses a backreference.",
        "Write the repeated part out, or match its shape with a class and a bounded "
        "repeat such as [a-z0-9]{8,40}.",
    ),
    PatternRefusal.LOOKAROUND: (
        "The pattern uses a lookahead or lookbehind.",
        "Match the text itself; for a context that must not follow, write a second rule "
        "or a negated class such as [^a-z].",
    ),
    PatternRefusal.GROUP_CONSTRUCT: (
        "The pattern uses a group construct outside the dialect (a named group or an inline flag).",
        "Use (...) or (?:...) only, and set ignoreCase: true on the rule instead of (?i).",
    ),
    PatternRefusal.NESTED_QUANTIFIER: (
        "A quantifier applies to something that already has a quantifier (nested repetition).",
        "Quantify a single character, a class or a group without a quantifier inside: "
        "write (?:ab)+ or [ab]+, never (?:a+)+.",
    ),
    PatternRefusal.LAZY_OR_POSSESSIVE: (
        "The pattern uses a lazy or possessive quantifier.",
        "Drop the ? or + after the quantifier: a rule only asks whether the pattern is "
        "found, so the plain quantifier finds the same literals.",
    ),
    PatternRefusal.REPEAT_TOO_LARGE: (
        f"A counted repeat is above {MAX_REPEAT}, or its range is empty.",
        f"Use {{m,n}} with m <= n <= {MAX_REPEAT}, or + for any length.",
    ),
    PatternRefusal.TOO_MANY_POSITIONS: (
        f"The pattern has more than {MAX_POSITIONS} positions once its counted repeats "
        "are written out.",
        "Use smaller counted repeats, or + and * instead of large {m,n}.",
    ),
    PatternRefusal.ANCHOR_POSITION: (
        "An anchor ^ or $ is not the first or last character of the pattern, or the "
        "pattern has a top-level |.",
        "Put ^ first and $ last only, and group the alternatives: ^(?:a|b)$.",
    ),
    PatternRefusal.MATCHES_EMPTY: (
        "The pattern matches the empty string, so it would find every literal.",
        "Make at least one character required: write a+ instead of a*.",
    ),
    PatternRefusal.UNSUPPORTED_ESCAPE: (
        "The pattern uses an escape outside the dialect, or a bare { } ] that is not part "
        "of a repeat or a class.",
        "Use \\d \\w \\s, their negations, \\t \\n \\r, or a backslash before a punctuation "
        "character such as \\. or \\{.",
    ),
    PatternRefusal.UNBALANCED: (
        "The pattern has an unbalanced parenthesis or ends with a backslash.",
        "Close every ( with ), and write \\\\ for a backslash.",
    ),
    PatternRefusal.BAD_CLASS: (
        "A character class is empty, has a reversed range, a nested [ or a set operation.",
        "Write ranges low to high, such as [a-z0-9], and escape [ ] - inside a class.",
    ),
    PatternRefusal.TOO_DEEP: (
        f"The pattern nests groups more than {MAX_DEPTH} deep.",
        "Write the alternatives side by side in one group: (?:a|b|c).",
    ),
}


class PatternError(ValueError):
    """A pattern outside the dialect: the reason, where (a character index, never the
    pattern's text) and the three parts of the paved road."""

    def __init__(self, reason: PatternRefusal, at: int) -> None:
        what, fix = _TEXTS[reason]
        self.reason = reason
        self.at = at
        self.message = f"{what} (at character {at})"
        self.fix = fix
        self.example = PATTERN_EXAMPLE
        super().__init__(self.message)


type Predicate = Callable[[str], bool]


def _category(name: str) -> Predicate:
    base: Predicate
    lower = name.lower()
    if lower == "d":
        base = str.isdecimal
    elif lower == "w":

        def base(c: str) -> bool:
            return c.isalnum() or c == "_"

    else:
        base = str.isspace
    if name.isupper():
        return lambda c: not base(c)
    return base


@dataclass(frozen=True)
class _Sym:
    test: Predicate


@dataclass(frozen=True)
class _Cat:
    parts: tuple["_Node", ...]


@dataclass(frozen=True)
class _Alt:
    options: tuple["_Node", ...]


@dataclass(frozen=True)
class _Star:
    inner: "_Node"
    at_least_once: bool = False


@dataclass(frozen=True)
class _Opt:
    inner: "_Node"


type _Node = _Sym | _Cat | _Alt | _Star | _Opt


@dataclass
class _Parser:
    text: str
    ignore_case: bool
    at: int = 0
    depth: int = 0

    def peek(self) -> str | None:
        return self.text[self.at] if self.at < len(self.text) else None

    def take(self) -> str:
        char = self.text[self.at]
        self.at += 1
        return char

    def refuse(self, reason: PatternRefusal, at: int | None = None) -> PatternError:
        return PatternError(reason, self.at if at is None else at)

    def literal(self, char: str) -> Predicate:
        if not self.ignore_case:
            return lambda c: c == char
        forms = frozenset({char, char.lower(), char.upper()})
        return lambda c: c in forms or c.lower() in forms or c.upper() in forms

    def alternation(self) -> tuple[_Node, bool]:
        """The node and whether it has a quantifier anywhere inside."""
        options = [self.concatenation()]
        while self.peek() == "|":
            self.take()
            options.append(self.concatenation())
        nodes = tuple(node for node, _ in options)
        quantified = any(q for _, q in options)
        return (nodes[0] if len(nodes) == 1 else _Alt(nodes)), quantified

    def concatenation(self) -> tuple[_Node, bool]:
        parts: list[_Node] = []
        quantified = False
        while (char := self.peek()) is not None and char not in "|)":
            node, inner = self.piece()
            parts.append(node)
            quantified = quantified or inner
        return _Cat(tuple(parts)), quantified

    def piece(self) -> tuple[_Node, bool]:
        start = self.at
        atom, inner = self.atom()
        if self.peek() not in _QUANTIFIERS:
            return atom, inner
        if inner:
            raise self.refuse(PatternRefusal.NESTED_QUANTIFIER)
        node = self.quantifier(atom, start)
        if self.peek() in ("?", "+"):
            raise self.refuse(PatternRefusal.LAZY_OR_POSSESSIVE)
        if self.peek() in _QUANTIFIERS:
            raise self.refuse(PatternRefusal.NESTED_QUANTIFIER)
        return node, True

    def quantifier(self, atom: _Node, start: int) -> _Node:
        char = self.take()
        if char == "?":
            return _Opt(atom)
        if char == "*":
            return _Star(atom)
        if char == "+":
            return _Star(atom, at_least_once=True)
        low, high = self.counts(start)
        parts: list[_Node] = [atom] * low
        if high is None:
            parts.append(_Star(atom))
        else:
            parts.extend([_Opt(atom)] * (high - low))
        return _Cat(tuple(parts))

    def counts(self, start: int) -> tuple[int, int | None]:
        close = self.text.find("}", self.at)
        body = self.text[self.at : close] if close >= 0 else ""
        low_text, comma, high_text = body.partition(",")
        if (
            close < 0
            or not low_text.isascii()
            or not low_text.isdigit()
            or (high_text and not (high_text.isascii() and high_text.isdigit()))
        ):
            raise self.refuse(PatternRefusal.UNSUPPORTED_ESCAPE, self.at - 1)
        self.at = close + 1
        low = int(low_text)
        high = None if comma and not high_text else int(high_text or low_text)
        top = low if high is None else high
        if top > MAX_REPEAT or top < low or top == 0:
            raise self.refuse(PatternRefusal.REPEAT_TOO_LARGE, start)
        return low, high

    def atom(self) -> tuple[_Node, bool]:
        start = self.at
        char = self.take()
        if char == "(":
            return self.group(start)
        if char == "[":
            return _Sym(self.char_class(start)), False
        if char == ".":
            return _Sym(lambda c: c != "\n"), False
        if char == "\\":
            return _Sym(self.escape(start, in_class=False)), False
        if char in "^$":
            raise self.refuse(PatternRefusal.ANCHOR_POSITION, start)
        if char in "*+?":
            raise self.refuse(PatternRefusal.NESTED_QUANTIFIER, start)
        if char in "{}]":
            raise self.refuse(PatternRefusal.UNSUPPORTED_ESCAPE, start)
        return _Sym(self.literal(char)), False

    def group(self, start: int) -> tuple[_Node, bool]:
        if self.peek() == "?":
            self.take()
            kind = self.peek()
            if kind in ("=", "!") or (kind == "<" and self.text[self.at + 1 : self.at + 2] in "=!"):
                raise self.refuse(PatternRefusal.LOOKAROUND, start)
            if kind == "P" and self.text[self.at + 1 : self.at + 2] == "=":
                raise self.refuse(PatternRefusal.BACKREFERENCE, start)
            if kind != ":":
                raise self.refuse(PatternRefusal.GROUP_CONSTRUCT, start)
            self.take()
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise self.refuse(PatternRefusal.TOO_DEEP, start)
        node, quantified = self.alternation()
        self.depth -= 1
        if self.peek() != ")":
            raise self.refuse(PatternRefusal.UNBALANCED, start)
        self.take()
        return node, quantified

    def escape(self, start: int, *, in_class: bool) -> Predicate:
        char = self.peek()
        if char is None:
            raise self.refuse(PatternRefusal.UNBALANCED, start)
        self.take()
        if char in _CATEGORIES:
            return self.cased(_category(char))
        if char in _CONTROL:
            return self.literal(_CONTROL[char])
        if char in _PUNCTUATION:
            return self.literal(char)
        if char.isdigit() and char != "0" and not in_class:
            raise self.refuse(PatternRefusal.BACKREFERENCE, start)
        raise self.refuse(PatternRefusal.UNSUPPORTED_ESCAPE, start)

    def cased(self, test: Predicate) -> Predicate:
        if not self.ignore_case:
            return test
        return lambda c: test(c) or test(c.lower()) or test(c.upper())

    def class_item(self, start: int) -> tuple[Predicate, str | None]:
        """A class member and, for a single character, the character (a range end)."""
        char = self.take()
        if char == "\\":
            escaped = self.peek()
            test = self.escape(start, in_class=True)
            if escaped in _CATEGORIES:
                return test, None
            return test, _CONTROL.get(escaped or "", escaped)
        if char == "[":
            raise self.refuse(PatternRefusal.BAD_CLASS, self.at - 1)
        if char in "&~|-" and self.peek() == char:
            raise self.refuse(PatternRefusal.BAD_CLASS, self.at - 1)
        return self.literal(char), char

    def char_class(self, start: int) -> Predicate:
        negated = self.peek() == "^"
        if negated:
            self.take()
        members: list[Predicate] = []
        while (char := self.peek()) != "]":
            if char is None:
                raise self.refuse(PatternRefusal.UNBALANCED, start)
            test, low = self.class_item(start)
            if self.peek() == "-" and self.text[self.at + 1 : self.at + 2] not in ("]", ""):
                if low is None:
                    raise self.refuse(PatternRefusal.BAD_CLASS, start)
                self.take()
                _, high = self.class_item(start)
                if high is None or ord(high) < ord(low):
                    raise self.refuse(PatternRefusal.BAD_CLASS, start)
                test = self.cased(self.char_range(low, high))
            members.append(test)
        self.take()
        if not members:
            raise self.refuse(PatternRefusal.BAD_CLASS, start)
        found = tuple(members)
        if negated:
            return lambda c: not any(member(c) for member in found)
        return lambda c: any(member(c) for member in found)

    @staticmethod
    def char_range(low: str, high: str) -> Predicate:
        first, last = ord(low), ord(high)
        return lambda c: first <= ord(c) <= last


@dataclass
class _Glushkov:
    tests: list[Predicate] = field(default_factory=list)
    follow: list[int] = field(default_factory=list)

    def build(self, node: _Node) -> tuple[bool, int, int]:
        """Nullable, first positions, last positions; every visit of a node gets positions
        of its own, so a repeat written out once per copy is a distinct part."""
        if isinstance(node, _Sym):
            if len(self.tests) >= MAX_POSITIONS:
                raise PatternError(PatternRefusal.TOO_MANY_POSITIONS, 0)
            self.tests.append(node.test)
            self.follow.append(0)
            bit = 1 << (len(self.tests) - 1)
            return False, bit, bit
        if isinstance(node, _Cat):
            nullable, first, last = True, 0, 0
            for part in node.parts:
                n, f, lst = self.build(part)
                self.link(last, f)
                first |= f if nullable else 0
                last = lst | (last if n else 0)
                nullable = nullable and n
            return nullable, first, last
        if isinstance(node, _Alt):
            built = [self.build(option) for option in node.options]
            nullable = any(n for n, _, _ in built)
            first = last = 0
            for _, f, lst in built:
                first |= f
                last |= lst
            return nullable, first, last
        if isinstance(node, _Star):
            n, f, lst = self.build(node.inner)
            self.link(lst, f)
            return (n if node.at_least_once else True), f, lst
        n, f, lst = self.build(node.inner)
        return True, f, lst

    def link(self, sources: int, targets: int) -> None:
        position = 0
        while sources:
            if sources & 1:
                self.follow[position] |= targets
            sources >>= 1
            position += 1


class BoundedPattern:
    """A pattern of the dialect, compiled. :meth:`search` reads each character once."""

    def __init__(self, source: str, *, ignore_case: bool = False) -> None:
        self.source = source
        self.ignore_case = ignore_case
        if len(source) > MAX_PATTERN_CHARS:
            raise PatternError(PatternRefusal.TOO_LONG, MAX_PATTERN_CHARS)
        body = source
        self.anchored_start = body.startswith("^")
        body = body[1:] if self.anchored_start else body
        self.anchored_end = body.endswith("$") and not _escaped_at_end(body)
        body = body[:-1] if self.anchored_end else body
        offset = 1 if self.anchored_start else 0
        parser = _Parser(body, ignore_case)
        try:
            node, _ = parser.alternation()
        except PatternError as error:
            raise PatternError(error.reason, error.at + offset) from None
        if parser.peek() is not None:
            raise PatternError(PatternRefusal.UNBALANCED, parser.at + offset)
        if isinstance(node, _Alt) and (self.anchored_start or self.anchored_end):
            raise PatternError(PatternRefusal.ANCHOR_POSITION, 0)
        automaton = _Glushkov()
        nullable, self._first, self._last = automaton.build(node)
        if nullable:
            raise PatternError(PatternRefusal.MATCHES_EMPTY, 0)
        self._tests = tuple(automaton.tests)
        self._tables = _follow_tables(automaton.follow)
        self._masks: dict[str, int] = {}

    @property
    def positions(self) -> int:
        return len(self._tests)

    def _mask(self, char: str) -> int:
        cached = self._masks.get(char)
        if cached is not None:
            return cached
        mask = 0
        for position, test in enumerate(self._tests):
            if test(char):
                mask |= 1 << position
        if len(self._masks) < MAX_CACHED_CHARS:
            self._masks[char] = mask
        return mask

    def _next(self, active: int) -> int:
        found = 0
        for table in self._tables:
            if not active:
                break
            low = active & 0xFF
            if low:
                found |= table[low]
            active >>= 8
        return found

    def search(self, text: str) -> bool:
        """Whether the pattern is found anywhere in ``text`` (``re.search`` semantics)."""
        active = 0
        end = len(text)
        for index, char in enumerate(text):
            reachable = self._next(active)
            if index == 0 or not self.anchored_start:
                reachable |= self._first
            active = reachable & self._mask(char)
            if active & self._last and (
                not self.anchored_end or index + 1 == end or (index + 2 == end and text[-1] == "\n")
            ):
                return True
            if not active and self.anchored_start:
                return False
        return False


def _escaped_at_end(body: str) -> bool:
    backslashes = len(body[:-1]) - len(body[:-1].rstrip("\\"))
    return backslashes % 2 == 1


def _follow_tables(follow: list[int]) -> tuple[tuple[int, ...], ...]:
    """Per eight positions, the union of the follow sets of every combination of their
    bits: one lookup per eight active positions."""
    tables: list[tuple[int, ...]] = []
    for chunk in range(0, len(follow), 8):
        sets = follow[chunk : chunk + 8]
        row = [0] * 256
        for bits in range(1, 256):
            low = bits & -bits
            index = low.bit_length() - 1
            row[bits] = row[bits ^ low] | (sets[index] if index < len(sets) else 0)
        tables.append(tuple(row))
    return tuple(tables)


def bounded_pattern(source: str, *, ignore_case: bool = False) -> BoundedPattern:
    """``source`` compiled, or :class:`PatternError` with the three-part message."""
    return BoundedPattern(source, ignore_case=ignore_case)
