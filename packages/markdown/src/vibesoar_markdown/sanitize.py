"""The second layer: nh3 (ammonia) with a strict allowlist (NFR-11).

The renderer never emits raw HTML, so this layer only matters if the first one has a
bug. It is configured as if every input were hostile.

``<img>`` exists only for the files of a comment (ADR 0023 A8): with ``attachments_of``
set to a ticket, an ``<img>`` keeps ``src`` and ``alt`` only, and ``src`` only when it is
exactly ``/api/v1/tickets/<that ticket>/attachments/<uuid>``. Without it (descriptions,
notes, the preview of a text without files) there is no ``<img>`` at all.
"""

import re
from contextvars import ContextVar

import nh3

from vibesoar_markdown.references import ATTACHMENT_SRC_RE, INTERNAL_HREF_RE, is_attachment_src

ALLOWED_TAGS = frozenset(
    {
        "a",
        "blockquote",
        "br",
        "code",
        "del",
        "em",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "input",
        "li",
        "ol",
        "p",
        "pre",
        "s",
        "strong",
        "table",
        "tbody",
        "td",
        "th",
        "thead",
        "tr",
        "ul",
    }
)
NO_GENERIC_ATTRIBUTES: frozenset[str] = frozenset()
"""Without an explicit empty ``*`` entry, ammonia would allow ``lang`` and ``title`` everywhere."""
ALLOWED_ATTRIBUTES: dict[str, frozenset[str]] = {
    "*": NO_GENERIC_ATTRIBUTES,
    "a": frozenset({"href", "class"}),
    "code": frozenset({"class"}),
    "input": frozenset({"type", "checked", "disabled", "class"}),
    "li": frozenset({"class"}),
    "ol": frozenset({"start"}),
    "td": frozenset({"style"}),
    "th": frozenset({"style"}),
    "ul": frozenset({"class"}),
}
ALLOWED_CLASSES = frozenset(
    {
        "ref",
        "ref-ticket",
        "ref-rule",
        "ref-mention",
        "contains-task-list",
        "task-list-item",
        "task-list-item-checkbox",
    }
)
_LANGUAGE_CLASS_RE = re.compile(r"^language-[a-z0-9+#-]{1,32}$")
LINK_REL = "noopener noreferrer nofollow"
IMAGE_ATTRIBUTES = frozenset({"src", "alt"})
"""What an ``<img>`` of a comment's file keeps (only with ``attachments_of``)."""

_IMAGE_TICKET: ContextVar[str | None] = ContextVar("vibesoar_markdown_image_ticket", default=None)
"""The ticket whose attachment URLs may be an ``<img src>`` during one :func:`sanitize`."""


def _attribute_filter(tag: str, attribute: str, value: str) -> str | None:
    """The kept value of an allowed attribute, or ``None`` to drop it.

    - ``img``: ``src`` only for an attachment of the ticket; ``alt`` is plain text, escaped by
      the serializer.
    - ``a``: an ``href`` to a file is dropped; a file is shown inline or as a chip, never as a
      link.
    - ``input``: ``type`` is always ``checkbox``; ``checked`` and ``disabled`` are boolean
      attributes, so their value is irrelevant.
    """
    if tag == "img":
        if attribute == "src":
            return value if is_attachment_src(value, _IMAGE_TICKET.get()) else None
        return value
    if tag == "a" and attribute == "href" and ATTACHMENT_SRC_RE.fullmatch(value):
        return None
    if attribute == "class":
        allowed = [
            c
            for c in value.split()
            if c in ALLOWED_CLASSES or (tag == "code" and _LANGUAGE_CLASS_RE.match(c))
        ]
        return " ".join(allowed) or None
    if tag == "input":
        if attribute == "type":
            return "checkbox"
        return attribute
    return value


def _relative_url(url: str) -> str | None:
    """Relative links are allowed only for in-app references such as ``/tickets/...``,
    and, as an image source, for the files of the ticket being sanitized for."""
    if INTERNAL_HREF_RE.fullmatch(url):
        return url
    return url if is_attachment_src(url, _IMAGE_TICKET.get()) else None


def _cleaner(tags: frozenset[str], attributes: dict[str, frozenset[str]]) -> nh3.Cleaner:
    return nh3.Cleaner(
        tags=tags,
        attributes=attributes,
        attribute_filter=_attribute_filter,
        link_rel=LINK_REL,
        url_schemes=frozenset({"https"}),
        url_relative=_relative_url,
        generic_attribute_prefixes=frozenset(),
        filter_style_properties=frozenset({"text-align"}),
        strip_comments=True,
    )


_CLEANER = _cleaner(ALLOWED_TAGS, ALLOWED_ATTRIBUTES)
_IMAGE_CLEANER = _cleaner(ALLOWED_TAGS | {"img"}, ALLOWED_ATTRIBUTES | {"img": IMAGE_ATTRIBUTES})


def sanitize(html: str, *, attachments_of: str | None = None) -> str:
    """Remove everything outside the allowlist. Script and style content is dropped.

    ``attachments_of`` (a ticket id) also allows ``<img src alt>`` for that ticket's
    attachment URLs; every other image loses its ``src``.
    """
    if attachments_of is None:
        return _CLEANER.clean(html)
    token = _IMAGE_TICKET.set(attachments_of)
    try:
        return _IMAGE_CLEANER.clean(html)
    finally:
        _IMAGE_TICKET.reset(token)
