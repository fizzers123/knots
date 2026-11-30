import ast
from textwrap import dedent

from vibesoar_lint.comments import RefusalKind, python_refusals


def refused(source: str, path: str = "apps/api/src/vibesoar_api/sessions.py") -> list[str]:
    text = dedent(source)
    data = text.encode()
    lines = text.splitlines()
    return [
        lines[f.line - 1].strip().strip('"').rstrip(".")
        for f in python_refusals(path, data, ast.parse(data))
        if f.kind is RefusalKind.STRAY_STRING
    ]


DOCUMENTED = '''
    """NFR-03: a session ends after 15 minutes without a request."""

    IDLE_LIMIT_SECONDS = 15 * 60
    """The idle limit of NFR-03."""


    class Session:
        """One sign-in, the unit the audit trail names (NFR-06)."""

        idle: int
        """Seconds without a request."""

        def expired(self) -> bool:
            """Expired sessions are refused before any read (deny by default, NFR-04)."""

            def nested() -> bool:
                """A nested function keeps its docstring too."""
                return True

            return nested() and self.idle > IDLE_LIMIT_SECONDS

        async def refresh(self) -> None:
            """Step-up MFA still applies (NFR-03)."""
'''


def test_every_docstring_and_attribute_docstring_passes() -> None:
    assert refused(DOCUMENTED) == []


def test_docstrings_pass_in_tests_migrations_and_scripts_alike() -> None:
    for path in (
        "apps/api/tests/test_sessions.py",
        "packages/db/src/vibesoar_db/migrations/versions/0099_sessions.py",
        "scripts/sessions.py",
    ):
        assert refused(DOCUMENTED, path) == []


STRAY = '''
    """The module."""


    def expire(sessions: list[int]) -> list[int]:
        """Docstring."""
        kept = [s for s in sessions if s < 900]
        "a string in the middle of the body"
        if kept:
            "a string inside a branch"
        return kept


    print("x")
    "a string after a call, not after an assignment"
    f"an f-string {expire}"
'''


def test_a_string_that_documents_nothing_is_a_comment() -> None:
    assert refused(STRAY) == [
        "a string in the middle of the body",
        "a string inside a branch",
        "a string after a call, not after an assignment",
        'f"an f-string {expire}',
    ]
