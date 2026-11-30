from vibesoar_markdown import MAX_REFERENCES, Reference, RefKind, extract_references, render
from vibesoar_markdown.checks import inert_problems as problems


def all_visible(_: Reference) -> bool:
    return True


def test_basic_markdown() -> None:
    html = render("**bold** _em_ ~~gone~~\n\n> quote\n\n1. one\n2. two")
    assert "<strong>bold</strong>" in html
    assert "<em>em</em>" in html
    assert "<s>gone</s>" in html
    assert "<blockquote>" in html
    assert "<ol>" in html


def test_code_block_keeps_language_class() -> None:
    html = render("```python\nprint('x')\n```")
    assert html == "<pre><code class=\"language-python\">print('x')\n</code></pre>"


def test_task_list_renders_disabled_checkboxes() -> None:
    html = render("- [ ] isolate\n- [x] reset password")
    assert 'class="contains-task-list"' in html
    assert html.count('type="checkbox"') == 2
    assert html.count('disabled="disabled"') == 2
    assert html.count('checked="checked"') == 1
    assert problems(html) == []


def test_https_link_is_kept_with_rel() -> None:
    html = render("[docs](https://intranet.example/runbook)")
    assert html == (
        '<p><a href="https://intranet.example/runbook" '
        'rel="noopener noreferrer nofollow">docs</a></p>'
    )


def test_http_and_relative_links_are_text() -> None:
    assert "<a" not in render("[x](http://intranet.example)")
    assert "<a" not in render("[x](/admin)")
    assert "<a" not in render("[x](https://)")


def test_images_are_not_rendered() -> None:
    html = render("![logo](https://cdn.example/logo.png)")
    assert "<img" not in html


def test_table_alignment_only_style() -> None:
    html = render("|a|b|\n|:-|-:|\n|1|2|")
    assert '<th style="text-align:left">a</th>' in html
    assert problems(html) == []


def test_references_become_links_when_visible() -> None:
    html = render("See #88, FW-REQ-31402 and @rkeller.", all_visible)
    assert '<a href="/rules/88" class="ref ref-rule"' in html
    assert '<a href="/tickets/FW-REQ-31402" class="ref ref-ticket"' in html
    assert '<a href="/users/rkeller" class="ref ref-mention"' in html
    assert ">@rkeller</a>." in html


def test_references_stay_text_by_default() -> None:
    html = render("See #88, FW-REQ-31402 and @rkeller.")
    assert html == "<p>See #88, FW-REQ-31402 and @rkeller.</p>"


def test_only_visible_references_are_linked() -> None:
    def only_rule(ref: Reference) -> bool:
        return ref.kind is RefKind.RULE

    html = render("#88 SEC-INC-48213 @rkeller", only_rule)
    assert html.count("<a ") == 1
    assert "SEC-INC-48213" in html
    assert "/tickets/" not in html


def test_references_in_code_and_links_are_ignored() -> None:
    text = "`SEC-INC-48213` [see @rkeller](https://x.example) ```#88```\n\n    @avogel"
    assert extract_references(text) == []
    assert 'class="ref' not in render(text, all_visible)


def test_extract_references_in_order_without_duplicates() -> None:
    text = "@rkeller see SEC-INC-48213 and #88. Again @rkeller and SEC-INC-48213."
    assert extract_references(text) == [
        Reference(RefKind.MENTION, "rkeller"),
        Reference(RefKind.TICKET, "SEC-INC-48213"),
        Reference(RefKind.RULE, "88"),
    ]


def test_not_references() -> None:
    text = (
        "mail rkeller@corp.example, https://x.example/a#88, XSEC-INC-48213, "
        "SEC-INC-123, sec-inc-48213, C#88, @R, a@rkeller, SEC-INC-48213-2"
    )
    assert extract_references(text) == []


def test_mention_with_dot_inside() -> None:
    assert extract_references("ping @r.keller.") == [Reference(RefKind.MENTION, "r.keller")]


def test_headings_are_not_rule_references() -> None:
    assert extract_references("# 88 heading") == []
    assert extract_references("#88 at line start") == [Reference(RefKind.RULE, "88")]


def test_render_is_deterministic() -> None:
    text = "Rule #88 is wider than FW-REQ-31402 asked for. @rkeller please check."
    assert render(text, all_visible) == render(text, all_visible)


def test_reference_href_and_text() -> None:
    assert Reference(RefKind.TICKET, "SEC-INC-48213").href == "/tickets/SEC-INC-48213"
    assert Reference(RefKind.RULE, "88").text == "#88"
    assert Reference(RefKind.MENTION, "rkeller").text == "@rkeller"


def test_references_are_capped_per_document() -> None:
    text = " ".join(f"#{n}" for n in range(1, 151))
    refs = extract_references(text)
    assert len(refs) == MAX_REFERENCES == 100
    assert refs[-1] == Reference(RefKind.RULE, "100")
    html = render(text, all_visible)
    assert html.count("<a ") == 100
    assert "#101" in html
    assert 'href="/rules/101"' not in html


def test_repeated_references_do_not_count_twice_against_the_cap() -> None:
    text = "#1 " * 500 + "#2"
    assert extract_references(text, max_references=2) == [
        Reference(RefKind.RULE, "1"),
        Reference(RefKind.RULE, "2"),
    ]
    assert render(text, all_visible, max_references=1).count("<a ") == 500
