from typing import Final

from vibesoar_lint.comments import Refusal, RefusalKind
from vibesoar_lint.findings import RuleText
from vibesoar_lint.suppressions import Suppression

RULE_ID: Final = "VL-1"
SEVERITY: Final = "blocking"
TITLE: Final = "A comment in the repository's code"
EXAMPLE: Final = "packages/lint/src/vibesoar_lint/tools.py"
FIX: Final = (
    "Say it in the code: a name that says what the comment said (rename the variable, "
    "function or class), a function extracted and named for what the block does, or a "
    "named constant for the value. Only two comments stay: "
    "`# WORKAROUND(<issue id or upstream link>): <what and until when>` and "
    "`# EXTERNAL(<system>): <what the external dependency requires>`; a tool pragma "
    "names its reason (`# noqa: S603 <reason>`). The why (an NFR or ADR reference, the "
    "security reasoning) goes in the docstring of the module, class or function."
)

VL_1: Final = RuleText(RULE_ID, TITLE, FIX, EXAMPLE)
NAMED_SUPPRESSION: Final = (
    "name the code it is for and why (`# noqa: S603 <reason>`, "
    "`# ruff: noqa: E501 <reason>`); never add a suppression to make a finding pass, "
    "follow the finding's fix instead"
)


def suppression_message(suppression: Suppression) -> str:
    if suppression.file_wide:
        return (
            "a file-wide `# ruff: noqa` that names no rule silences every ruff rule in the "
            f"file, whatever the baseline allows; {NAMED_SUPPRESSION}"
        )
    return (
        "a `# noqa` that names no rule silences every ruff rule on its line, whatever the "
        f"baseline allows; {NAMED_SUPPRESSION}"
    )


def message(refusal: Refusal, count: int, allowed: int) -> str:
    budget = f"this file has {count} comment lines and its baseline allows {allowed}"
    if refusal.kind is RefusalKind.STRAY_STRING:
        return (
            f"a string statement of {refusal.lines} lines that documents nothing: it is no "
            f"docstring of a module, class or function, nor follows an assignment of a module "
            f"or class; {budget}"
        )
    if refusal.kind is RefusalKind.AD_HOC_TAG:
        return f"an ad-hoc {refusal.tag} note, which is never an allowed form; {budget}"
    return f"a comment that is neither a WORKAROUND nor an EXTERNAL note; {budget}"
