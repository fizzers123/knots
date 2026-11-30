"""The first layer: markdown-it-py with raw HTML disabled, then nh3.

- CommonMark plus tables, strikethrough and task lists (rendered as disabled checkboxes).
- Raw HTML is off, so ``<script>`` and ``<img onerror>`` stay text.
- Images only for a comment's own files (ADR 0023 A8): ``![alt](attachment:<name>)``
  becomes ``<img src="/api/v1/tickets/<ticket>/attachments/<id>" alt="...">`` when the
  caller passes the comment's files as ``attachments``. Every other image renders as it
  did before images existed: an ``https`` one as ``!`` and a link, anything else as text.
  So a text never makes the reader's browser fetch a URL of its choosing (NFR-01, NFR-02).
- Links must be ``https``. Any other scheme or a relative path is rendered as text; a link
  to ``attachment:<name>`` keeps its text only.
- References (``SEC-INC-48213``, ``#88``, ``@rkeller``) become in-app links only when the
  ``visible`` callback allows it. References in code, inside links and in an image's alt
  text stay text.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from markdown_it import MarkdownIt
from markdown_it.token import Token
from mdit_py_plugins.tasklists import tasklists_plugin

from vibesoar_markdown.references import (
    ATTACHMENT_SCHEME,
    MAX_REFERENCES,
    Reference,
    Visibility,
    attachment_src,
    deny_all,
    find_references,
)
from vibesoar_markdown.sanitize import sanitize


def is_allowed_link(url: str) -> bool:
    """Only absolute ``https`` links with a host. ``url`` is already normalized."""
    lowered = url.strip().lower()
    return lowered.startswith("https://") and len(lowered) > len("https://")


def is_attachment_reference(url: str) -> bool:
    """``attachment:<name>`` (normalized), with a name."""
    return url.startswith(ATTACHMENT_SCHEME) and len(url) > len(ATTACHMENT_SCHEME)


class _SafeMarkdownIt(MarkdownIt):
    def validateLink(self, url: str) -> bool:  # noqa: N802 markdown-it API name
        return is_allowed_link(url) or is_attachment_reference(url)


def _build() -> MarkdownIt:
    md = _SafeMarkdownIt("commonmark", {"html": False, "linkify": False, "typographer": False})
    md.enable(["table", "strikethrough"])
    md.disable(["html_inline", "html_block"])
    md.use(tasklists_plugin, enabled=False)
    return md


_MD = _build()


def attachment_href(file_name: str) -> str:
    """``attachment:<file_name>`` as the parser sees it in a destination (percent-encoded
    where markdown encodes), so references and files can be compared exactly."""
    return str(_MD.normalizeLink(ATTACHMENT_SCHEME + file_name))


@dataclass(frozen=True)
class AttachmentLinks:
    """The files one comment may show inline (ADR 0023 A8).

    ``files`` maps each file name to its attachment id. ``attachment:<name>`` in the
    comment's text resolves to that file's download URL on ``ticket_id``; nothing else
    becomes an image.
    """

    ticket_id: str
    files: Mapping[str, str]
    _sources: dict[str, str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        sources = {
            attachment_href(name): attachment_src(self.ticket_id, attachment_id)
            for name, attachment_id in self.files.items()
        }
        object.__setattr__(self, "_sources", sources)

    def source(self, href: str) -> str | None:
        """The download URL ``href`` (``attachment:<name>``, normalized) resolves to."""
        return self._sources.get(href)


def _walk_inline(
    children: Sequence[Token],
    on_reference: Callable[[Reference], list[Token] | None],
    attachments: AttachmentLinks | None,
) -> list[Token]:
    """Drop unsafe links, resolve images and give each reference outside links to
    ``on_reference``.

    ``on_reference`` returns replacement tokens, or ``None`` to keep the text as it is. An
    https image that is no attachment renders as before images existed: "!" and the link.
    """
    result: list[Token] = []
    kept_links: list[bool] = []
    for token in children:
        if token.type == "image":
            replacement = _image(token, attachments)
            if replacement is not None:
                result.append(replacement)
                continue
            fallback = _image_fallback(token)
            if fallback.type == "text" and not kept_links:
                result.extend(_split_text(fallback, on_reference))
            elif fallback.type == "text":
                result.append(fallback)
            else:
                result.extend([_text("!"), fallback, *(token.children or []), _close_link()])
            continue
        if token.type == "link_open":
            href = token.attrGet("href")
            keep = isinstance(href, str) and is_allowed_link(href)
            kept_links.append(keep)
            if keep:
                result.append(token)
            continue
        if token.type == "link_close":
            if kept_links.pop() if kept_links else False:
                result.append(token)
            continue
        if token.type != "text" or kept_links:
            result.append(token)
            continue
        result.extend(_split_text(token, on_reference))
    return result


def _image(token: Token, attachments: AttachmentLinks | None) -> Token | None:
    """The ``<img>`` of a resolved ``attachment:<name>``, with ``src`` and ``alt`` only; the
    renderer turns the children into the alt text."""
    src = token.attrGet("src")
    if attachments is None or not isinstance(src, str):
        return None
    resolved = attachments.source(src)
    if resolved is None:
        return None
    image = Token("image", "img", 0)
    image.attrs = {"src": resolved, "alt": ""}
    image.children = token.children
    image.content = token.content
    return image


def _image_fallback(token: Token) -> Token:
    """An image that is not one of the comment's files: a link token for an ``https``
    source (the link checks then apply), else the markdown as plain text."""
    src = token.attrGet("src")
    if isinstance(src, str) and is_allowed_link(src):
        opening = Token("link_open", "a", 1)
        opening.attrs = {"href": src}
        return opening
    return _text(f"![{token.content}]({src if isinstance(src, str) else ''})")


def _close_link() -> Token:
    return Token("link_close", "a", -1)


def _split_text(
    token: Token, on_reference: Callable[[Reference], list[Token] | None]
) -> list[Token]:
    out: list[Token] = []
    text = token.content
    pos = 0
    for start, end, ref in find_references(text):
        replacement = on_reference(ref)
        if replacement is None:
            continue
        if start > pos:
            out.append(_text(text[pos:start]))
        out.extend(replacement)
        pos = end
    if pos == 0:
        return [token]
    if pos < len(text):
        out.append(_text(text[pos:]))
    return out


def _text(content: str) -> Token:
    token = Token("text", "", 0)
    token.content = content
    return token


def _link(ref: Reference) -> list[Token]:
    opening = Token("link_open", "a", 1)
    opening.attrs = {"href": ref.href, "class": f"ref ref-{ref.kind.value}"}
    return [opening, _text(ref.text), _close_link()]


def _parse(
    text_md: str,
    on_reference: Callable[[Reference], list[Token] | None],
    max_references: int,
    attachments: AttachmentLinks | None,
) -> list[Token]:
    """Parse and post-process. Only the first ``max_references`` distinct references count."""
    seen: set[Reference] = set()

    def capped(ref: Reference) -> list[Token] | None:
        if ref not in seen:
            if len(seen) >= max_references:
                return None
            seen.add(ref)
        return on_reference(ref)

    tokens = _MD.parse(text_md)
    for token in tokens:
        if token.type == "inline" and token.children is not None:
            token.children = _walk_inline(token.children, capped, attachments)
    return tokens


def render(
    text_md: str,
    visible: Visibility = deny_all,
    *,
    max_references: int = MAX_REFERENCES,
    attachments: AttachmentLinks | None = None,
) -> str:
    """Markdown to sanitized HTML. The same input and visibility give the same output.

    Surrounding whitespace is stripped, as the API contract models do, so the stored
    rendering and ``POST /markdown/preview`` are byte for byte identical. ``attachments``
    are the comment's own files, which its ``attachment:<name>`` images show.
    """

    def link_if_visible(ref: Reference) -> list[Token] | None:
        return _link(ref) if visible(ref) else None

    tokens = _parse(text_md, link_if_visible, max_references, attachments)
    html = _MD.renderer.render(tokens, _MD.options, {})
    ticket = attachments.ticket_id if attachments is not None else None
    return sanitize(html, attachments_of=ticket).strip()


def extract_references(
    text_md: str,
    *,
    max_references: int = MAX_REFERENCES,
    attachments: AttachmentLinks | None = None,
) -> list[Reference]:
    """References in reading order, without duplicates. Code and link text are skipped.

    At most ``max_references``: the same ones ``render()`` would link with the same
    ``attachments``.
    """
    found: list[Reference] = []

    def visit(ref: Reference) -> list[Token] | None:
        if ref not in found:
            found.append(ref)
        return None

    _parse(text_md, visit, max_references, attachments)
    return found


def attachment_references(text_md: str) -> list[str]:
    """Every ``attachment:<name>`` destination of an image or a link, normalized (compare
    with :func:`attachment_href`), in reading order, without duplicates. Code is skipped."""
    found: list[str] = []

    def visit(tokens: Sequence[Token]) -> None:
        for token in tokens:
            url = token.attrGet("src") if token.type == "image" else token.attrGet("href")
            if (
                token.type in {"image", "link_open"}
                and isinstance(url, str)
                and is_attachment_reference(url)
                and url not in found
            ):
                found.append(url)
            if token.children:
                visit(token.children)

    visit(_MD.parse(text_md))
    return found
