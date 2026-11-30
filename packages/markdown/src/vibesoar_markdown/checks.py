"""Checks that HTML cannot run code. Used by the XSS suites here and in the API."""

from html.parser import HTMLParser

from vibesoar_markdown.references import INTERNAL_HREF_RE, is_attachment_src
from vibesoar_markdown.sanitize import ALLOWED_ATTRIBUTES, ALLOWED_TAGS, IMAGE_ATTRIBUTES

URL_ATTRIBUTES = frozenset({"href", "src", "action", "formaction", "xlink:href", "srcset"})


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[tuple[str, list[tuple[str, str | None]]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, attrs))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, attrs))


def inert_problems(html: str, *, attachments_of: str | None = None) -> list[str]:
    """Every reason why ``html`` might not be inert. Empty means inert.

    An ``<img>`` is inert only with ``attachments_of`` (a ticket id) and a ``src`` that is
    exactly one of that ticket's attachment URLs (ADR 0023 A8).
    """
    collector = _Collector()
    collector.feed(html)
    collector.close()
    found: list[str] = []
    for tag, attrs in collector.elements:
        if tag == "img":
            found.extend(_image_problems(attrs, attachments_of))
            continue
        if tag not in ALLOWED_TAGS:
            found.append(f"tag {tag}")
        allowed = ALLOWED_ATTRIBUTES.get(tag, frozenset()) | ALLOWED_ATTRIBUTES["*"] | {"rel"}
        for name, value in attrs:
            if name.startswith("on"):
                found.append(f"event handler {tag}[{name}]")
            if name not in allowed:
                found.append(f"attribute {tag}[{name}]")
            if name in URL_ATTRIBUTES:
                url = (value or "").strip()
                if not (url.lower().startswith("https://") or INTERNAL_HREF_RE.fullmatch(url)):
                    found.append(f"url {tag}[{name}]={url!r}")
            if name == "style" and value is not None and value.split(":")[0] != "text-align":
                found.append(f"style {value!r}")
    return found


def _image_problems(attrs: list[tuple[str, str | None]], ticket_id: str | None) -> list[str]:
    if ticket_id is None:
        return ["tag img"]
    found: list[str] = []
    for name, value in attrs:
        if name not in IMAGE_ATTRIBUTES:
            found.append(f"attribute img[{name}]")
        if name == "src" and not is_attachment_src(value or "", ticket_id):
            found.append(f"url img[src]={value!r}")
    return found
