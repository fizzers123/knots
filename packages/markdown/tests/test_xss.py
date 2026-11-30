"""XSS suite (NFR-11): every payload must render inert, through both layers."""

import pytest

from vibesoar_markdown import AttachmentLinks, render, sanitize
from vibesoar_markdown.checks import inert_problems as problems
from vibesoar_markdown.references import INTERNAL_HREF_RE

SCRIPT_TAGS = [
    "<script>alert(1)</script>",
    "<SCRIPT SRC=https://evil.example/x.js></SCRIPT>",
    "<scr<script>ipt>alert(1)</script>",
    "```\n</code><script>alert(1)</script>\n```",
    "`<script>alert(1)</script>`",
]
JAVASCRIPT_AND_OTHER_SCHEMES = [
    "[click](javascript:alert(1))",
    "[click](JaVaScRiPt:alert(1))",
    "[click](  javascript:alert(1)  )",
    "[click](java\tscript:alert(1))",
    "[click](javascript&#58;alert(1))",
    "[click](&#x6A;avascript:alert(1))",
    "[click](%6Aavascript:alert(1))",
    "<javascript:alert(1)>",
    "[click][ref]\n\n[ref]: javascript:alert(1)",
    "[click](vbscript:msgbox(1))",
    "[click](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)",
    "[click](file:///etc/passwd)",
    "[click](http://plain-http.example)",
    "[click](//evil.example)",
    "[click](/admin)",
    '[click](https://ok.example "title" onmouseover="alert(1)")',
    '[click](https://ok.example"onmouseover="alert(1))',
]
IMAGE_ONERROR = [
    "<img src=x onerror=alert(1)>",
    "![x](x onerror=alert(1))",
    '![x](https://evil.example/x.png "a" onerror="alert(1)")',
    "![x](javascript:alert(1))",
    '<img src="x" onerror="alert(1)"/>',
]
SVG = [
    "<svg onload=alert(1)>",
    "<svg><script>alert(1)</script></svg>",
    '<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>',
    "<svg><animate onbegin=alert(1) attributeName=x dur=1s>",
    "![x](data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+)",
]
OTHER_HTML_VECTORS = [
    "<iframe src=https://evil.example></iframe>",
    "<a href=javascript:alert(1)>x</a>",
    "<body onload=alert(1)>",
    "<style>body{background:url(javascript:alert(1))}</style>",
    '<div style="background:url(javascript:alert(1))">x</div>',
    "<math><mi xlink:href=javascript:alert(1)>x</mi></math>",
    "<form action=javascript:alert(1)><button>x</button></form>",
    "<!-- --><script>alert(1)</script> -->",
    "<details open ontoggle=alert(1)>",
    "<input autofocus onfocus=alert(1)>",
    "- [ ] <img src=x onerror=alert(1)>",
    "SEC-INC-48213<script>alert(1)</script>",
    "@rkeller<img src=x onerror=alert(1)>",
]
PAYLOADS = [*SCRIPT_TAGS, *JAVASCRIPT_AND_OTHER_SCHEMES, *IMAGE_ONERROR, *SVG, *OTHER_HTML_VECTORS]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_render_is_inert(payload: str) -> None:
    for visible in (lambda _: True, lambda _: False):
        html = render(payload, visible)
        assert problems(html) == [], html
        assert "<script" not in html.lower()
        assert "<svg" not in html.lower()
        assert "<img" not in html.lower()


FILES = AttachmentLinks("SEC-INC-48213", {"x": "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b"})
"""A comment with one file named ``x``: the payloads above that use ``x`` as a source must
still not become images (ADR 0023 A8)."""
ATTACHMENT_PAYLOADS = [
    "![x](attachment:x onerror=alert(1))",
    '![x](attachment:x "a" onerror="alert(1)")',
    "![x](javascript:attachment:x)",
    "![x](/api/v1/tickets/SEC-INC-40001/attachments/3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b)",
    "![x](//evil.example/api/v1/tickets/SEC-INC-48213/attachments/3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b)",
    '<img src="/api/v1/tickets/SEC-INC-48213/attachments/3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b">',
]


@pytest.mark.parametrize("payload", PAYLOADS + ATTACHMENT_PAYLOADS)
def test_render_with_the_comments_files_is_inert(payload: str) -> None:
    html = render(payload, lambda _: True, attachments=FILES)
    assert problems(html, attachments_of="SEC-INC-48213") == [], html
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()


@pytest.mark.parametrize("payload", PAYLOADS)
def test_sanitizer_with_an_image_ticket_makes_raw_html_inert(payload: str) -> None:
    html = sanitize(payload, attachments_of="SEC-INC-48213")
    assert problems(html, attachments_of="SEC-INC-48213") == [], html
    assert "<script" not in html.lower()


@pytest.mark.parametrize("payload", PAYLOADS)
def test_sanitizer_alone_makes_raw_html_inert(payload: str) -> None:
    """Defence in depth: the nh3 layer handles hostile HTML even without markdown-it."""
    html = sanitize(payload)
    assert problems(html) == [], html
    assert "<script" not in html.lower()


def test_script_text_stays_visible_but_escaped() -> None:
    assert render("<script>alert(1)</script>") == "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>"


def test_javascript_link_is_not_a_link() -> None:
    assert "<a" not in render("[click](javascript:alert(1))")


def test_sanitizer_drops_unknown_relative_links() -> None:
    assert sanitize('<a href="/admin">x</a>') == '<a rel="noopener noreferrer nofollow">x</a>'


def test_sanitizer_keeps_in_app_reference_links() -> None:
    html = sanitize('<a href="/tickets/SEC-INC-48213" class="ref ref-ticket evil">x</a>')
    assert 'href="/tickets/SEC-INC-48213"' in html
    assert 'class="ref ref-ticket"' in html


def test_sanitizer_drops_script_content() -> None:
    assert sanitize("<p>a<script>alert(1)</script>b</p>") == "<p>ab</p>"


def test_sanitizer_forces_checkbox_inputs() -> None:
    html = sanitize('<input type="text" value="x" onfocus="alert(1)">')
    assert html == '<input type="checkbox">'


def test_sanitizer_allows_no_generic_attributes() -> None:
    html = sanitize('<p title="x" lang="en" dir="rtl" id="a" data-x="1" aria-label="y">t</p>')
    assert html == "<p>t</p>"


@pytest.mark.parametrize(
    "href",
    [
        "/tickets/SEC-INC-48213\n",
        "/tickets/SEC-INC-48213\n/../admin",
        "/tickets/SEC-INC-48213/x",
        "x/tickets/SEC-INC-48213",
        "/users/rkeller?next=https://evil.example",
    ],
)
def test_sanitizer_requires_exact_in_app_href(href: str) -> None:
    assert "href" not in sanitize(f'<a href="{href}">x</a>')


def test_internal_href_pattern_is_anchored_at_the_very_end() -> None:
    assert INTERNAL_HREF_RE.fullmatch("/rules/88")
    assert not INTERNAL_HREF_RE.fullmatch("/rules/88\n")
