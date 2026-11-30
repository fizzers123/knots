"""The incident ``openUserRiskCase`` creates: its title and its markdown context.

It is a **possible account compromise** (ADR 0029 IR9, Q6 decided A): an account that looks
used by someone else, the verdict "likely victim". It is never an insider risk case: those
open only from a specific trigger, never from a UEBA score (IRG1). The title keeps the
prefixes ``UEBA risk: `` and ``UEBA alert risk (`` that
``vibesoar_api.insider_cases.service.names_ueba_title`` recognises, so an incident opened
here can never be the trigger of an insider case either.

The context is the **public** score only, as every reader of the entity graph sees it:
the score, band and verdict, who scored it, and one table row per factor with its points,
weight and what was observed. A restricted factor (HR need-to-know) is named with its
weight and "restricted"; its value is never copied into a work item, whose readers are
decided by the work item's class and team, not by the topic (NFR-07). Interpolated values
are escaped as plain text (``activity.notes.escape``); the analyst's reason is their own
markdown, sanitized like every description when it is rendered (NFR-11).
"""

from datetime import UTC
from typing import Final

from vibesoar_api.activity.notes import escape
from vibesoar_contracts.tickets import MAX_MARKDOWN
from vibesoar_contracts.ueba import RiskFactorStatus, RiskScore, RiskScoredByKind, RiskScoreMode

TITLE_NAME_MAX: Final = 200
BAND_WORDS: Final = {"low": "low", "medium": "medium", "high": "high"}
VERDICT_WORDS: Final = {
    "likely_victim": "likely victim",
    "low_risk": "low risk",
    "review": "review",
}


COMPROMISE: Final = "possible account compromise"
"""What the incident is about (ADR 0029 IR9): never an insider risk case."""


def case_title(display_name: str, score: RiskScore) -> str:
    name = " ".join(display_name.split())[:TITLE_NAME_MAX]
    if score.mode is RiskScoreMode.ALERT_RISK:
        return (
            f"UEBA alert risk ({score.provider}): {COMPROMISE} of {name}, highest alert "
            f"{score.score} of {score.max_score} ({score.band.value})"
        )
    return (
        f"UEBA risk: {COMPROMISE} of {name}, scores {score.score} of {score.max_score} "
        f"({score.band.value})"
    )


def _scored_by(score: RiskScore) -> str:
    by = score.scored_by
    if by.kind is RiskScoredByKind.FLOW:
        return f"KNOTS Simple UEBA, flow {escape(by.flow_id or '')} v{by.version}"
    if by.kind is RiskScoredByKind.PRODUCT and score.mode is RiskScoreMode.ALERT_RISK:
        return (
            f"{escape(by.connector_id or '')}'s alert risk (the highest risk score of its "
            "alerts about the user; the product has no per-user score)"
        )
    if by.kind is RiskScoredByKind.PRODUCT:
        return f"imported from {escape(by.connector_id or '')}"
    reason = f" ({escape(by.fallback_reason.replace('_', ' '))})" if by.fallback_reason else ""
    return f"the KNOTS default of KNOTS Simple UEBA{reason}"


def _row(score: RiskScore, index: int) -> str:
    factor = score.factors[index]
    label = escape(factor.label)
    if factor.status is RiskFactorStatus.RESTRICTED:
        return (
            f"| {label} | restricted | {factor.max_points} | Restricted "
            f"({escape(factor.need_to_know or '')} need-to-know): not copied into the case |"
        )
    observed = escape(factor.observed or "")
    points = factor.points if factor.points is not None else 0
    return f"| {label} | {points} | {factor.max_points} | {observed} |"


def case_description(entity_id: str, reason: str, score: RiskScore) -> str:
    verdict = f", {VERDICT_WORDS[score.verdict.value]}" if score.verdict is not None else ""
    when = f"{score.computed_at.astimezone(UTC):%Y-%m-%d %H:%M}"
    lines = [
        f"Opened from the UEBA risk page of `{entity_id}` as a {COMPROMISE}: the account "
        "may be used by someone else. This incident is not an insider risk case.",
        "",
        reason.strip(),
        "",
        "## UEBA score",
        "",
        f"**{score.score} of {score.max_score}**, {BAND_WORDS[score.band.value]}{verdict}. "
        f"Scored by {_scored_by(score)}, {when} UTC, over the last {score.window_days} days.",
    ]
    if score.peer_group is not None:
        group = score.peer_group
        lines += ["", f"Peer group: {escape(group.label)} ({group.size} people)."]
    if not score.complete:
        lines += ["", "Incomplete: a data source was not available."]
    first = "Alert" if score.mode is RiskScoreMode.ALERT_RISK else "Factor"
    lines += [
        "",
        f"| {first} | Points | Weight | Observed |",
        "| --- | --- | --- | --- |",
        *(_row(score, i) for i in range(len(score.factors))),
    ]
    text = "\n".join(lines) + "\n"
    return text[:MAX_MARKDOWN]
