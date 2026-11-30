from typing import Final

from knots.lint import Severity
from knots.lint.catalog import CatalogBlock, CatalogEntry

from vibesoar_lint.catalog_rules import RULE_ENTRIES
from vibesoar_lint.rule import EXAMPLE, FIX, RULE_ID, TITLE

APPLIES_TO: Final = "repository code: Python, TypeScript, JavaScript"
ORIGIN: Final = (
    "AN-075, the user's decision 2 of 2026-11-23 (Wave A8); docstrings allowed by the user's "
    "decision of 2026-11-25 (AN-086)"
)
WHY: Final = (
    "The code must be clear enough on its own, for the model and for people. A comment "
    "repeats what a name could say, goes stale when the code changes and is still read as "
    "true. Only two facts cannot live in a name: a workaround (until when, and why) and what "
    "an external dependency requires. The why of a module, class or function (an NFR or ADR "
    "reference, the security reasoning) goes in its docstring, or in TypeScript in a `/** */` "
    "doc block directly before the declaration; neither counts. A string statement or a "
    "`/** */` that documents nothing is a comment. "
    "`packages/lint/baseline/comments.json` holds the comments that existed when the rule "
    "came; a file never goes above its count, and a new file starts at zero."
)
SOURCE: Final = "AN-075"
PYTHON_PATH: Final = "Python:"
TYPESCRIPT_PATH: Final = "TypeScript:"

BAD_PYTHON: Final = """def expire(sessions: list[Session]) -> list[Session]:
    # 900 seconds is the 15 minute idle limit
    kept = [s for s in sessions if s.idle_seconds < 900]  # TODO: from the config
    "the audit trail needs the expired ones too"
    return kept
"""
GOOD_PYTHON: Final = '''IDLE_LIMIT_SECONDS: Final = 15 * 60
"""NFR-03: a session ends after 15 minutes without a request."""


def without_idle_sessions(sessions: list[Session]) -> list[Session]:
    """Expired sessions are dropped before any read: deny by default (NFR-04)."""
    return [session for session in sessions if session.idle_seconds < IDLE_LIMIT_SECONDS]


def policy_key(policy: FirewallPolicy) -> str:
    # EXTERNAL(FortiGate): a policy id is unique only inside its VDOM, so the key names both
    return f"{policy.vdom}/{policy.policy_id}"
'''
BAD_TYPESCRIPT: Final = """export async function load(id: string): Promise<Ticket> {
  /** the proxy drops the first request */
  // so try three times
  return fetchWithRetry(`/api/tickets/${id}`, 3);
}
"""
GOOD_TYPESCRIPT: Final = """\
// WORKAROUND(AN-075): the demo proxy drops a first request until its image 2.4 lands
const ATTEMPTS_THROUGH_THE_DEMO_PROXY = 3;

/** Reads one ticket; the API masks CID fields without need to know (NFR-07). */
export async function ticketById(id: string): Promise<Ticket> {
  return fetchWithRetry(`/api/tickets/${id}`, ATTEMPTS_THROUGH_THE_DEMO_PROXY);
}
"""

VL_1: Final = CatalogEntry(
    id=RULE_ID,
    severity=Severity.BLOCKING,
    title=TITLE,
    applies_to=APPLIES_TO,
    origin=ORIGIN,
    source=SOURCE,
    example=EXAMPLE,
    why=WHY,
    fix=FIX,
    bad=(
        CatalogBlock(PYTHON_PATH, "python", BAD_PYTHON),
        CatalogBlock(TYPESCRIPT_PATH, "ts", BAD_TYPESCRIPT),
    ),
    good=(
        CatalogBlock(PYTHON_PATH, "python", GOOD_PYTHON),
        CatalogBlock(TYPESCRIPT_PATH, "ts", GOOD_TYPESCRIPT),
    ),
)


def entries() -> tuple[CatalogEntry, ...]:
    return (VL_1, *RULE_ENTRIES)
