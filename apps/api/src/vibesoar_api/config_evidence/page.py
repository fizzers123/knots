"""The evidence bundle as a printable page: markdown, and that markdown rendered by the
platform's pipeline (``vibesoar_markdown.render``: markdown-it with HTML disabled, then
nh3), as everywhere else in KNOTS (NFR-11).

The page holds what the bundle holds, as tables: ids, hashes, counts, reason codes,
schema paths, case ids and times. Every value is escaped for markdown before it enters a
table, so nothing in it can become a link, an image or markup; free text (an approver's
note) is cut and kept on one line. The HTML page has no script, no style and no external
reference: the API's CSP (``default-src 'none'``) applies to it unchanged.
"""

import html
import re
from collections.abc import Iterable, Sequence
from datetime import datetime

from vibesoar_contracts.config import (
    ConfigEvidence,
    ConfigGateCheck,
    ImpactDiffLine,
)
from vibesoar_markdown import render

NOTE_MAX = 300
_SPECIAL = re.compile(r"([\\`*_\[\]()#!|<>~&])")
"""What can start markup in a table cell: emphasis, code, links, images, autolinks,
entities, raw HTML (disabled anyway) and the cell separator."""
_SPACE = re.compile(r"\s+")


def esc(value: object) -> str:
    """One table cell: markdown escaped, on one line, ``—`` for nothing."""
    if value is None or value == "" or value == []:
        return "—"
    if isinstance(value, bool):
        text = "yes" if value else "no"
    elif isinstance(value, datetime):
        text = value.isoformat()
    elif isinstance(value, list | tuple):
        text = ", ".join(str(v) for v in value)
    else:
        text = str(value)
    return _SPECIAL.sub(r"\\\1", _SPACE.sub(" ", text).strip())


def _note(value: str | None) -> str | None:
    """Free text, cut; the table cell escapes it like every other value."""
    if not value:
        return None
    return value if len(value) <= NOTE_MAX else value[:NOTE_MAX] + "…"


def _table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    body = ["| " + " | ".join(esc(cell) for cell in row) + " |" for row in rows]
    return [*lines, *(body or ["| " + " | ".join("—" for _ in header) + " |"]), ""]


def _gate_evidence(check: ConfigGateCheck) -> str:
    parts: list[str] = []
    if check.waived:
        parts.append("waived")
    if check.shadow_evaluation_ids:
        parts.append(f"shadow {', '.join(check.shadow_evaluation_ids)}")
    if check.shadow_hours is not None:
        parts.append(f"{check.shadow_hours:.1f} h")
    if check.shadow_decisions is not None:
        parts.append(f"{check.shadow_decisions} decisions")
    if check.impact_sha256:
        parts.append(f"impact {check.impact_sha256}")
    if check.approval_id:
        parts.append(f"approval {check.approval_id}")
    if check.case_ids_changed:
        parts.append(f"changed cases {', '.join(check.case_ids_changed)}")
    if check.justification:
        parts.append(f"justification {_note(check.justification)}")
    return "; ".join(parts)


def _diff_row(line: ImpactDiffLine) -> list[object]:
    return [
        line.area.value,
        line.path,
        None if line.role is None else line.role.value,
        line.action,
        None if line.ticket_type is None else line.ticket_type.value,
        line.before,
        line.after,
        line.direction.value,
    ]


def markdown(bundle: ConfigEvidence) -> str:
    """The printable page as markdown."""
    v = bundle.version
    label = f"{v.domain.value.upper()} version {v.version}"
    out: list[str] = [f"# Evidence: {esc(label)}", ""]
    out.append(f"Generated {esc(bundle.generated_at)}. Ids, hashes and counts only.")
    out.append("")
    out.append("## Version")
    out.append("")
    out += _table(
        ["Field", "Value"],
        [
            ["Status", v.status.value],
            ["Origin", v.origin.value],
            ["Commit", v.commit_sha],
            ["Content SHA-256", v.content_sha256],
            ["Compiled SHA-256", v.compiled_sha256],
            ["Schema version", v.schema_version],
            ["Author", v.author_id],
            ["Contributors", v.contributor_ids],
            ["Committed", v.committed_at],
            ["Synced", v.synced_at],
            ["Deployed to TEST by", v.deployed_by],
            ["Deployed at", v.deployed_at],
            ["Justification", bundle.justification],
            ["Promoted by", v.promoted_by],
            ["Promoted at", v.promoted_at],
            ["Restored by", v.restored_by],
            ["Restored at", v.restored_at],
            ["Degraded at", v.degraded_at],
            ["Wider", v.wider],
            ["Narrower", v.narrower],
            ["Emergency", v.emergency],
            ["Restore previous", None if v.restore_previous is None else v.restore_previous.value],
        ],
    )
    out += ["## Structural diff", ""]
    if bundle.diff is None:
        out += ["No earlier version to compare with.", ""]
    else:
        out += [f"Against version {bundle.diff.against_version}.", ""]
        out += _table(
            ["Area", "Path", "Role", "Action", "Type", "Before", "After", "Direction"],
            [_diff_row(line) for line in bundle.diff.lines],
        )
        out += _table(["Changed document"], [[t.path] for t in bundle.diff.text])
    out += ["## Checks", ""]
    out += _table(
        ["Check", "Passed", "Compiled SHA-256", "Failures", "Checked at"],
        [
            [c.kind.value, c.passed, c.compiled_sha256, c.failure_count, c.checked_at]
            for c in bundle.checks
        ],
    )
    out += ["## Guardrail and access suite runs", ""]
    out += _table(
        [
            "Run",
            "Environment",
            "Status",
            "Guardrail decisions",
            "Guardrail failures",
            "Cases",
            "Passed",
            "Failed",
            "Failed cases",
            "Removed cases",
            "Changed cases",
            "Finished",
        ],
        [
            [
                r.id,
                r.environment.value,
                r.status.value,
                r.guardrail_decisions,
                r.guardrail_failures,
                r.cases_total,
                r.cases_passed,
                r.cases_failed,
                r.failed_case_ids,
                r.removed_case_ids,
                r.changed_case_ids,
                r.finished_at,
            ]
            for r in bundle.access_test_runs
        ],
    )
    out += ["## Impact report", ""]
    if bundle.impact is None:
        out += ["No impact report.", ""]
    else:
        i = bundle.impact
        out += _table(
            ["Field", "Value"],
            [
                ["Report", i.id],
                ["Report SHA-256", i.report_sha256],
                ["Against version", i.against_version],
                ["Directory synced at", i.directory_synced_at],
                ["Computed at", i.computed_at],
                ["People gaining", i.totals.people_gaining],
                ["People losing", i.totals.people_losing],
                ["Largest read change", i.totals.largest_read_change],
                ["Wider", i.wider],
                ["Narrower", i.narrower],
            ],
        )
        out += _table(
            ["Person", "Role set", "Gains", "Losses"],
            [
                [p.user_id, [r.value for r in p.role_set], len(p.gained), len(p.lost)]
                for p in i.people
            ],
        )
    out += ["## Shadow evaluations", ""]
    out += _table(
        ["Evaluation", "Against PROD", "Status", "Started", "Ended", "Same", "Allowed", "Denied"],
        [
            [
                s.id,
                s.prod_version,
                s.status.value,
                s.started_at,
                s.ended_at,
                s.counts.same,
                s.counts.newly_allowed,
                s.counts.newly_denied,
            ]
            for s in bundle.shadow_evaluations
        ],
    )
    out += ["## Owner approvals", ""]
    out += _table(
        ["Approval", "Approver", "Decision", "Decided at", "Note"],
        [
            [
                a.id,
                a.approver_id,
                None if a.decision is None else a.decision.value,
                a.decided_at,
                _note(a.note),
            ]
            for a in bundle.approvals
        ],
    )
    out += ["## Promotion gate", ""]
    if bundle.gate is None:
        out += ["Not promoted (or its audit record is not in the trail yet).", ""]
    else:
        out += [f"Passed at {esc(bundle.gate.evaluated_at)}.", ""]
        out += _table(
            ["Check", "Passed", "Evidence"],
            [[c.name.value, c.passed, _gate_evidence(c)] for c in bundle.gate.checks],
        )
    out += ["## Activations", ""]
    out += _table(
        ["Activation", "Kind", "From", "To", "By", "At"],
        [
            [a.id, a.kind.value, a.from_version, a.version, a.activated_by, a.activated_at]
            for a in bundle.activations
        ],
    )
    out += ["## Processes that loaded it", ""]
    out += _table(
        ["Process", "Kind", "Status", "Refusal", "Loaded", "Last seen"],
        [
            [
                load.process_instance,
                load.process_kind.value,
                load.status.value,
                None if load.refusal is None else load.refusal.value,
                load.loaded_at,
                load.last_seen_at,
            ]
            for load in bundle.loads
        ],
    )
    return "\n".join(out)


def page(bundle: ConfigEvidence) -> str:
    """The printable page as a complete HTML document (sanitized body, no script)."""
    v = bundle.version
    title = html.escape(f"{v.domain.value.upper()} v{v.version} evidence")
    body = render(markdown(bundle))
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f"<title>{title}</title>\n</head>\n<body>\n{body}\n</body>\n</html>\n"
    )
