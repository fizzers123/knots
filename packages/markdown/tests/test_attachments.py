"""Images of a comment's own files (ADR 0023 A8), and every other image stays text."""

import pytest

from vibesoar_markdown import (
    AttachmentLinks,
    attachment_href,
    attachment_references,
    attachment_src,
    extract_references,
    is_attachment_src,
    render,
    sanitize,
)
from vibesoar_markdown.checks import inert_problems

TICKET = "SEC-INC-48213"
OTHER = "SEC-INC-40001"
SHOT_ID = "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b"
PDF_ID = "5e7a9c1d-3f5b-4c8e-a0d2-4f6b8d0a2c3e"
SHOT_URL = f"/api/v1/tickets/{TICKET}/attachments/{SHOT_ID}"
EVEN_THIS_TICKETS_URL = f"![x]({SHOT_URL})"
"""Only ``attachment:<name>`` resolves, never a download URL, not even this ticket's."""
FILES = AttachmentLinks(
    TICKET,
    {"screenshot-2026-11-06-1432.png": SHOT_ID, "Q3 report (final).pdf": PDF_ID},
)


def html_of(text: str, attachments: AttachmentLinks | None = FILES) -> str:
    return render(text, lambda _: True, attachments=attachments)


def test_a_reference_to_a_file_of_the_comment_becomes_an_image() -> None:
    html = html_of("Console ![Screenshot 14:32](attachment:screenshot-2026-11-06-1432.png)")
    assert html == f'<p>Console <img src="{SHOT_URL}" alt="Screenshot 14:32"></p>'
    assert inert_problems(html, attachments_of=TICKET) == []


def test_a_name_with_spaces_resolves_in_angle_brackets() -> None:
    html = html_of("![report](<attachment:Q3 report (final).pdf>)")
    assert f'src="/api/v1/tickets/{TICKET}/attachments/{PDF_ID}"' in html


def test_the_image_keeps_src_and_alt_only() -> None:
    html = html_of('![x](attachment:screenshot-2026-11-06-1432.png "title")')
    assert "title" not in html
    assert html == f'<p><img src="{SHOT_URL}" alt="x"></p>'


def test_alt_text_is_plain_text_and_escaped() -> None:
    alt = 'a" onerror="alert(1) **b** SEC-INC-48213'
    html = html_of(f"![{alt}](attachment:screenshot-2026-11-06-1432.png)")
    assert "<strong" not in html
    assert "<a " not in html
    assert 'alt="a&quot; onerror=&quot;alert(1) b SEC-INC-48213"' in html
    assert inert_problems(html, attachments_of=TICKET) == []


def test_without_the_comments_files_an_attachment_reference_is_text() -> None:
    text = "![Screenshot](attachment:screenshot-2026-11-06-1432.png)"
    assert html_of(text, None) == f"<p>{text}</p>"


def test_an_unknown_name_stays_text() -> None:
    html = html_of("![x](attachment:other.png)")
    assert html == "<p>![x](attachment:other.png)</p>"


def test_a_link_to_a_file_keeps_its_text_only() -> None:
    assert html_of("[the shot](attachment:screenshot-2026-11-06-1432.png)") == "<p>the shot</p>"


@pytest.mark.parametrize(
    "payload",
    [
        "![x](https://evil.example/x.png)",
        "![x](//evil.example/x.png)",
        "![x](http://intranet.example/x.png)",
        "![x](javascript:alert(1))",
        "![x](data:image/png;base64,iVBORw0KGgo=)",
        f"![x](/api/v1/tickets/{OTHER}/attachments/{SHOT_ID})",
        EVEN_THIS_TICKETS_URL,
        f"![x](https://knots.example{SHOT_URL})",
        "![x](ATTACHMENT:screenshot-2026-11-06-1432.png)",
        "![x](attachment:)",
        "<img src=x onerror=alert(1)>",
        f'<img src="{SHOT_URL}">',
        "`![x](attachment:screenshot-2026-11-06-1432.png)`",
    ],
)
def test_every_other_image_source_stays_text(payload: str) -> None:
    for attachments in (FILES, None):
        html = html_of(payload, attachments)
        assert "<img" not in html, html
        assert inert_problems(html, attachments_of=TICKET) == [], html


def test_an_https_image_renders_as_before_images_existed() -> None:
    html = render("![logo](https://cdn.example/logo.png)")
    assert html == (
        '<p>!<a href="https://cdn.example/logo.png" rel="noopener noreferrer nofollow">logo</a></p>'
    )


def test_attachment_references_lists_images_and_links_but_not_code() -> None:
    text = (
        "![a](attachment:a.png) [b](attachment:b.pdf) `![c](attachment:c.png)`\n\n"
        "```\n![d](attachment:d.png)\n```\n\n"
        "![a again](attachment:a.png) ![e](<attachment:e f.png>)"
    )
    assert attachment_references(text) == [
        "attachment:a.png",
        "attachment:b.pdf",
        attachment_href("e f.png"),
    ]
    assert attachment_href("e f.png") == "attachment:e%20f.png"


def test_references_in_alt_text_are_not_linked_or_extracted() -> None:
    text = "![FW-REQ-31402](attachment:screenshot-2026-11-06-1432.png) SEC-INC-48213"
    keys = [r.key for r in extract_references(text, attachments=FILES)]
    assert keys == ["SEC-INC-48213"]


def test_sanitizer_keeps_an_image_of_the_ticket_only_with_its_ticket() -> None:
    raw = f'<img src="{SHOT_URL}" alt="a" title="t" onerror="alert(1)" class="x">'
    assert sanitize(raw, attachments_of=TICKET) == f'<img src="{SHOT_URL}" alt="a">'
    assert sanitize(raw) == ""
    assert "src" not in sanitize(raw, attachments_of=OTHER)


@pytest.mark.parametrize(
    "src",
    [
        f"/api/v1/tickets/{OTHER}/attachments/{SHOT_ID}",
        "https://evil.example/x.png",
        "//evil.example/x.png",
        "javascript:alert(1)",
        "data:image/png;base64,iVBORw0KGgo=",
        f"{SHOT_URL}?x=1",
        f"{SHOT_URL}/../../admin",
        f"{SHOT_URL}\n",
        SHOT_URL.upper(),
    ],
)
def test_sanitizer_drops_every_other_image_source(src: str) -> None:
    html = sanitize(f'<img src="{src}" alt="x">', attachments_of=TICKET)
    assert "src" not in html
    assert inert_problems(html, attachments_of=TICKET) == []


def test_sanitizer_never_links_to_an_attachment() -> None:
    html = sanitize(f'<a href="{SHOT_URL}">x</a>', attachments_of=TICKET)
    assert "href" not in html


def test_the_image_ticket_does_not_leak_into_the_next_call() -> None:
    sanitize("<p>x</p>", attachments_of=TICKET)
    assert sanitize(f'<img src="{SHOT_URL}">') == ""


def test_attachment_src_round_trip() -> None:
    assert attachment_src(TICKET, SHOT_ID) == SHOT_URL
    assert is_attachment_src(SHOT_URL, TICKET)
    assert not is_attachment_src(SHOT_URL, OTHER)
    assert not is_attachment_src(SHOT_URL, None)


def test_inert_problems_flags_images_without_a_ticket_or_with_a_foreign_source() -> None:
    assert inert_problems(f'<img src="{SHOT_URL}">') == ["tag img"]
    assert inert_problems(f'<img src="{SHOT_URL}">', attachments_of=OTHER) != []
    assert inert_problems(f'<img src="{SHOT_URL}" onerror="x">', attachments_of=TICKET) != []
