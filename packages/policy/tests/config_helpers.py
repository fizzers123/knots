"""Helpers for the configuration tests: the baseline documents with one change."""

from vibesoar_policy.config.compiler import baseline_documents, compile_rbac
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal

GP_009 = (
    "    readByTicketType: # widens ticket.read (and so ticket.watch) for these types only\n"
    "      firewall_request: global # GP-009, decision of the user 2026-11-01\n"
    "      firewall_change: global\n"
    "      rule_recertification: global\n"
)
"""GP-009's lines in the baseline ``roles.yaml``: the SOC reads every firewall ticket."""


def changed(document: str, old: str, new: str) -> dict[str, bytes]:
    """The baseline documents with ``old`` replaced by ``new`` once in ``document``."""
    files = baseline_documents()
    raw = files[document].decode()
    if old not in raw:
        msg = f"{old!r} is not in the baseline {document}.yaml"
        raise AssertionError(msg)
    files[document] = raw.replace(old, new, 1).encode()
    return files


def refusals_of(files: dict[str, bytes]) -> tuple[Refusal, ...]:
    """The refusals of compiling ``files``; fails the test if they compile."""
    try:
        compile_rbac(files)
    except ConfigRefusedError as error:
        return error.refusals
    msg = "the documents compiled, a refusal was expected"
    raise AssertionError(msg)


def triples(refusals: tuple[Refusal, ...]) -> set[tuple[str, str, Guardrail | None]]:
    return {(r.path, r.reason.value, r.guardrail) for r in refusals}
