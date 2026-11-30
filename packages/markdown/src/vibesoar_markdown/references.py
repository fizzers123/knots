"""References inside markdown: ticket IDs, firewall rules and mentions."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

TICKET_PATTERN = r"(?:SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}"
"""Same format as ``vibesoar_contracts.ids.TICKET_ID_PATTERN`` (a test keeps them equal)."""
RULE_PATTERN = r"[0-9]{1,9}"
"""The number after ``#``, for example ``88`` in ``#88``."""
MENTION_PATTERN = r"[a-z][a-z0-9_.-]{0,61}[a-z0-9_]"
"""A login after ``@``. It never ends in ``.`` or ``-``, so ``@rkeller.`` ends a sentence."""

REFERENCE_RE = re.compile(
    rf"(?<![\w@#/.-])"
    rf"(?:(?P<ticket>{TICKET_PATTERN})|#(?P<rule>{RULE_PATTERN})|@(?P<mention>{MENTION_PATTERN}))"
    rf"(?![\w@#/-])"
)


class RefKind(StrEnum):
    TICKET = "ticket"
    RULE = "rule"
    MENTION = "mention"


@dataclass(frozen=True, slots=True)
class Reference:
    kind: RefKind
    key: str
    """``SEC-INC-48213``, ``88`` or ``rkeller``."""

    @property
    def text(self) -> str:
        """How the reference is written in markdown."""
        prefix = {RefKind.TICKET: "", RefKind.RULE: "#", RefKind.MENTION: "@"}[self.kind]
        return prefix + self.key

    @property
    def href(self) -> str:
        """In-app path the web app routes. Relative, never an external URL."""
        base = {RefKind.TICKET: "/tickets/", RefKind.RULE: "/rules/", RefKind.MENTION: "/users/"}
        return base[self.kind] + self.key


INTERNAL_HREF_RE = re.compile(
    rf"(?:/tickets/{TICKET_PATTERN}|/rules/{RULE_PATTERN}|/users/{MENTION_PATTERN})\Z"
)
"""The only relative links the sanitizer lets through. Use with ``fullmatch``."""

UUID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
"""Same format as ``vibesoar_contracts.ids.Uuid`` (lower case)."""
ATTACHMENT_SCHEME = "attachment:"
"""``![Screenshot 14:32](attachment:screenshot-2026-11-06-1432.png)`` places a file of the
comment in its text (ADR 0023 A8). Lower case only."""
ATTACHMENT_PATH_PREFIX = "/api/v1/tickets/"
"""``vibesoar_contracts.routes.API_PREFIX`` plus ``/tickets/`` (a test keeps them equal)."""
ATTACHMENT_SRC_RE = re.compile(
    rf"/api/v1/tickets/(?P<ticket>{TICKET_PATTERN})/attachments/{UUID_PATTERN}\Z"
)
"""The download route of a comment's file (``getAttachment``). Use with ``fullmatch``."""


def attachment_src(ticket_id: str, attachment_id: str) -> str:
    """The URL an inline image of ``ticket_id`` is served from."""
    return f"{ATTACHMENT_PATH_PREFIX}{ticket_id}/attachments/{attachment_id}"


def is_attachment_src(url: str, ticket_id: str | None) -> bool:
    """Whether ``url`` is exactly the download URL of a file of ``ticket_id``."""
    match = ATTACHMENT_SRC_RE.fullmatch(url)
    return match is not None and ticket_id is not None and match.group("ticket") == ticket_id


MAX_REFERENCES = 100
"""Distinct references resolved per document. Further ones stay plain text."""

Visibility = Callable[[Reference], bool]
"""Answers whether the reader may see a reference. Only visible references become links."""


def deny_all(_: Reference) -> bool:
    """Default visibility: link nothing (deny by default, NFR-04)."""
    return False


def find_references(text: str) -> list[tuple[int, int, Reference]]:
    """Every reference in plain ``text`` as ``(start, end, reference)``."""
    found: list[tuple[int, int, Reference]] = []
    for match in REFERENCE_RE.finditer(text):
        if (ticket := match.group("ticket")) is not None:
            ref = Reference(RefKind.TICKET, ticket)
        elif (rule := match.group("rule")) is not None:
            ref = Reference(RefKind.RULE, rule)
        else:
            ref = Reference(RefKind.MENTION, match.group("mention"))
        found.append((match.start(), match.end(), ref))
    return found
