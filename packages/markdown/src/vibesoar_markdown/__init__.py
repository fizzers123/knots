"""Markdown render and sanitize.

``render()`` is the only way KNOTS turns markdown into HTML. The API stores raw markdown
and renders it with this function for the feed and for ``POST /markdown/preview``, so the
preview always equals the stored result.
"""

from vibesoar_markdown.references import (
    ATTACHMENT_SCHEME,
    ATTACHMENT_SRC_RE,
    MAX_REFERENCES,
    MENTION_PATTERN,
    RULE_PATTERN,
    TICKET_PATTERN,
    Reference,
    RefKind,
    Visibility,
    attachment_src,
    deny_all,
    is_attachment_src,
)
from vibesoar_markdown.render import (
    AttachmentLinks,
    attachment_href,
    attachment_references,
    extract_references,
    render,
)
from vibesoar_markdown.sanitize import sanitize

__all__ = [
    "ATTACHMENT_SCHEME",
    "ATTACHMENT_SRC_RE",
    "MAX_REFERENCES",
    "MENTION_PATTERN",
    "RULE_PATTERN",
    "TICKET_PATTERN",
    "AttachmentLinks",
    "RefKind",
    "Reference",
    "Visibility",
    "attachment_href",
    "attachment_references",
    "attachment_src",
    "deny_all",
    "extract_references",
    "is_attachment_src",
    "render",
    "sanitize",
]
