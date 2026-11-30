import ast
from textwrap import dedent

from vibesoar_lint.comments import RefusalKind, counted_lines, python_refusals


def refusals(source: str, path: str = "apps/api/src/vibesoar_api/sample.py") -> list[RefusalKind]:
    data = dedent(source).encode()
    return [found.kind for found in python_refusals(path, data, ast.parse(data))]


def lines(source: str, path: str = "apps/api/src/vibesoar_api/sample.py") -> int:
    data = dedent(source).encode()
    return counted_lines(python_refusals(path, data, ast.parse(data)))


def test_a_new_comment_is_refused() -> None:
    assert refusals("limit = 900  # the idle limit in seconds\n") == [RefusalKind.COMMENT]


def test_a_hash_inside_a_string_is_never_a_comment() -> None:
    source = """
        CHANNEL = "#soc-alerts"
        PATTERN = '# not a comment'
        TEMPLATE = f"{CHANNEL} # still a string"
        BLOCK = \"\"\"
        # a line of a string
        \"\"\"
    """
    assert refusals(source) == []


def test_every_allowed_form_passes_in_place() -> None:
    source = """\
        #!/usr/bin/env python3
        # -*- coding: utf-8 -*-
        import subprocess

        # WORKAROUND(AN-075): the proxy drops a first request until its image 2.4 lands
        ATTEMPTS = 2
        # EXTERNAL(FortiGate): a policy id is unique only inside its VDOM
        KEY = "vdom/policy"
        subprocess.run(["git", "status"], check=True)  # noqa: S603, S607 fixed arguments
    """
    assert refusals(source) == []


def test_an_ad_hoc_tag_is_named() -> None:
    data = b"x = 1  # TODO: from the config\n"
    found = python_refusals("apps/a.py", data, ast.parse(data))
    assert [(f.kind, f.tag) for f in found] == [(RefusalKind.AD_HOC_TAG, "TODO")]


def test_docstrings_are_where_the_why_goes_and_never_count() -> None:
    source = '''
        """NFR-03: the idle limit of a session."""


        class Session:
            """One sign-in."""

            idle: int
            """Seconds without a request."""

            def expire(self) -> bool:
                """Whether it is over."""
                return self.idle > 900
    '''
    assert refusals(source) == []


def test_a_stray_string_counts_every_line() -> None:
    source = '''
        def expire() -> None:
            """The docstring."""
            x = 1
            print(x)
            """First line.

            Third line.
            """
    '''
    assert refusals(source) == [RefusalKind.STRAY_STRING]
    assert lines(source) == 4


def test_a_comment_counts_one_line_each() -> None:
    assert lines("# one\n# two\nx = 1  # three\n") == 3


def test_a_note_continued_on_the_next_line_counts_the_continuation() -> None:
    note = "# EXTERNAL(FortiGate): a policy id is unique only inside its VDOM,\n"
    source = note + "#   so the key names both\n"
    assert refusals(source) == [RefusalKind.COMMENT]
