"""What a ``privacy`` version changes, as the structural diff of the impact report (AN-012).

The diff compares the compiled documents, not the text. Each line names a document path and
carries enums, numbers and short hashes only, never free text (names, labels, guidance and
notes as ``sha256:<16 hex>``):

- **controllers** (``breach_controller``): added, removed, a new jurisdiction or DPO team,
  a new name: ``both`` (who signs off, and which law applies, is never only safer);
- **vocabularies** (``breach_vocabulary``): an entry removed is ``wider`` (less can be
  documented, a signal may be lost), an entry added ``narrower``; a mark (``sensitive``,
  ``clientIdentifying``) removed ``wider``, added ``narrower``; a new label ``both``;
- **the risk method** (``breach_risk_method``): a matrix cell with a lower rating is
  ``wider``, a higher one ``narrower``; **a rating floor removed is ``wider``** (the issue's
  rule), as is a lower floor or one naming fewer categories; an added, higher or wider
  floor is ``narrower``;
- **templates** (``breach_notice_template``): removed ``wider``; added, renamed or a
  section's text changed ``both`` (it changes what the persons concerned read);
- **retention** (``breach_retention``): shorter ``wider``, longer ``narrower``;
- the document's ``validated`` sign-off and ``notes``: ``both``.

**Every change needs the owner approval** in this domain, in either direction
(``PrivacySpec.owner_approves_every_change``, ADR 0028 PD6: "The owner approves every
change: the documents are the bank's reading of the law, as for ``compliance``."). The
directions tell the reviewer what changed.
"""

import hashlib
from collections.abc import Iterable, Mapping

from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_compliance.privacy.schema import (
    CategoryDocument,
    EntryDocument,
    FloorDocument,
    NoticeTemplateDocument,
)
from vibesoar_compliance.privacy.vocabulary import DOCUMENT, LEVELS, level_rank, rating_rank
from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_policy.config.refusals import path_of

A = ImpactArea
D = ImpactDirection
PRESENT = "present"


def _hash(text: str | None) -> str | None:
    if text is None:
        return None
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _at(*parts: str) -> str:
    return path_of(DOCUMENT, list(parts))


def _line(
    area: ImpactArea, path: str, before: str | None, after: str | None, direction: D
) -> ImpactDiffLine | None:
    if before == after:
        return None
    return ImpactDiffLine(area=area, path=path, before=before, after=after, direction=direction)


def _set_direction(before: set[str], after: set[str]) -> D:
    """More is ``narrower`` (more is documented or raised), fewer ``wider``."""
    if before <= after:
        return D.NARROWER
    if after <= before:
        return D.WIDER
    return D.BOTH


def _label(values: Iterable[str]) -> str:
    return ", ".join(sorted(values))[:200]


def _presence[T](
    area: ImpactArea,
    parts: tuple[str, ...],
    before: Mapping[str, T],
    after: Mapping[str, T],
    *,
    added: D,
    removed: D,
) -> list[ImpactDiffLine | None]:
    lines: list[ImpactDiffLine | None] = []
    for key in sorted(set(before) | set(after)):
        if key not in after:
            lines.append(_line(area, _at(*parts, key), PRESENT, None, removed))
        elif key not in before:
            lines.append(_line(area, _at(*parts, key), None, PRESENT, added))
    return lines


def _controllers(before: CompiledPrivacy, after: CompiledPrivacy) -> list[ImpactDiffLine | None]:
    b, a = before.breach.controllers, after.breach.controllers
    lines = _presence(A.BREACH_CONTROLLER, ("controllers",), b, a, added=D.BOTH, removed=D.BOTH)
    for key in sorted(set(b) & set(a)):
        old, new = b[key], a[key]
        for field, x, y in (
            (
                "jurisdiction",
                old.jurisdiction and old.jurisdiction.value,
                new.jurisdiction and new.jurisdiction.value,
            ),
            ("dpoTeam", old.dpo_team, new.dpo_team),
            ("name", _hash(old.name), _hash(new.name)),
            ("notes", _hash(old.notes), _hash(new.notes)),
        ):
            lines.append(_line(A.BREACH_CONTROLLER, _at("controllers", key, field), x, y, D.BOTH))
    return lines


def _entries(
    name: str,
    b: Mapping[str, EntryDocument | CategoryDocument],
    a: Mapping[str, EntryDocument | CategoryDocument],
) -> list[ImpactDiffLine | None]:
    lines = _presence(A.BREACH_VOCABULARY, (name,), b, a, added=D.NARROWER, removed=D.WIDER)
    for key in sorted(set(b) & set(a)):
        old, new = b[key], a[key]
        lines.append(
            _line(
                A.BREACH_VOCABULARY,
                _at(name, key, "label"),
                _hash(old.label),
                _hash(new.label),
                D.BOTH,
            )
        )
        if isinstance(old, CategoryDocument) and isinstance(new, CategoryDocument):
            for mark, x, y in (
                ("sensitive", old.sensitive, new.sensitive),
                ("clientIdentifying", old.client_identifying, new.client_identifying),
            ):
                if x != y:
                    lines.append(
                        _line(
                            A.BREACH_VOCABULARY,
                            _at(name, key, mark),
                            str(x).lower(),
                            str(y).lower(),
                            D.NARROWER if y else D.WIDER,
                        )
                    )
    return lines


def _vocabularies(before: CompiledPrivacy, after: CompiledPrivacy) -> list[ImpactDiffLine | None]:
    b, a = before.breach, after.breach
    return [
        *_entries("dataCategories", b.data_categories, a.data_categories),
        *_entries(
            "subjectCategories",
            {k.value: v for k, v in b.subject_categories.items()},
            {k.value: v for k, v in a.subject_categories.items()},
        ),
        *_entries("likelyHarms", b.likely_harms, a.likely_harms),
    ]


def _floor(key: str, old: FloorDocument, new: FloorDocument) -> list[ImpactDiffLine | None]:
    lines: list[ImpactDiffLine | None] = []
    if old.severity is not new.severity:
        higher = level_rank(new.severity) > level_rank(old.severity)
        lines.append(
            _line(
                A.BREACH_RISK_METHOD,
                _at("riskMethod", "floors", key, "severity"),
                old.severity.value,
                new.severity.value,
                D.NARROWER if higher else D.WIDER,
            )
        )
    x, y = set(old.categories), set(new.categories)
    if x != y:
        lines.append(
            _line(
                A.BREACH_RISK_METHOD,
                _at("riskMethod", "floors", key, "categories"),
                _label(x),
                _label(y),
                _set_direction(x, y),
            )
        )
    return lines


def _risk_method(before: CompiledPrivacy, after: CompiledPrivacy) -> list[ImpactDiffLine | None]:
    b, a = before.breach.risk_method, after.breach.risk_method
    lines: list[ImpactDiffLine | None] = []
    for likelihood in LEVELS:
        for severity in LEVELS:
            x = b.matrix.get(likelihood, {}).get(severity)
            y = a.matrix.get(likelihood, {}).get(severity)
            if x == y:
                continue
            if x is None or y is None:
                direction = D.WIDER if y is None else D.NARROWER
            else:
                direction = D.NARROWER if rating_rank(y) > rating_rank(x) else D.WIDER
            lines.append(
                _line(
                    A.BREACH_RISK_METHOD,
                    _at("riskMethod", "matrix", likelihood.value, severity.value),
                    None if x is None else x.value,
                    None if y is None else y.value,
                    direction,
                )
            )
    lines += _presence(
        A.BREACH_RISK_METHOD,
        ("riskMethod", "floors"),
        b.floors,
        a.floors,
        added=D.NARROWER,
        removed=D.WIDER,
    )
    for key in sorted(set(b.floors) & set(a.floors)):
        lines += _floor(key, b.floors[key], a.floors[key])
    return lines


def _template_lines(
    key: str, old: NoticeTemplateDocument, new: NoticeTemplateDocument
) -> list[ImpactDiffLine | None]:
    lines = [
        _line(
            A.BREACH_NOTICE_TEMPLATE,
            _at("noticeTemplates", key, "name"),
            _hash(old.name),
            _hash(new.name),
            D.BOTH,
        )
    ]
    for section in sorted(set(old.sections) | set(new.sections)):
        x, y = old.sections.get(section), new.sections.get(section)
        path = _at("noticeTemplates", key, "sections", section.value)
        if y is None:
            lines.append(_line(A.BREACH_NOTICE_TEMPLATE, path, PRESENT, None, D.WIDER))
        elif x is None:
            lines.append(_line(A.BREACH_NOTICE_TEMPLATE, path, None, PRESENT, D.NARROWER))
        else:
            lines.append(
                _line(
                    A.BREACH_NOTICE_TEMPLATE,
                    path,
                    _hash(x.heading + "\n" + x.guidance),
                    _hash(y.heading + "\n" + y.guidance),
                    D.BOTH,
                )
            )
    return lines


def _templates(before: CompiledPrivacy, after: CompiledPrivacy) -> list[ImpactDiffLine | None]:
    b, a = before.breach.notice_templates, after.breach.notice_templates
    lines = _presence(
        A.BREACH_NOTICE_TEMPLATE, ("noticeTemplates",), b, a, added=D.BOTH, removed=D.WIDER
    )
    for key in sorted(set(b) & set(a)):
        lines += _template_lines(key, b[key], a[key])
    return lines


def _document(before: CompiledPrivacy, after: CompiledPrivacy) -> list[ImpactDiffLine | None]:
    b, a = before.breach, after.breach
    x, y = b.retention.years, a.retention.years
    return [
        _line(
            A.BREACH_RETENTION,
            _at("retention", "years"),
            str(x),
            str(y),
            D.WIDER if y < x else D.NARROWER,
        ),
        _line(
            A.BREACH_RISK_METHOD,
            _at("validated"),
            str(b.validated).lower(),
            str(a.validated).lower(),
            D.BOTH,
        ),
        _line(A.BREACH_RISK_METHOD, _at("notes"), _hash(b.notes), _hash(a.notes), D.BOTH),
    ]


def structural_diff(before: CompiledPrivacy, after: CompiledPrivacy) -> list[ImpactDiffLine]:
    """Every line, in document order: controllers, vocabularies, the method, templates,
    retention and the document's own fields."""
    found = [
        *_controllers(before, after),
        *_vocabularies(before, after),
        *_risk_method(before, after),
        *_templates(before, after),
        *_document(before, after),
    ]
    return [line for line in found if line is not None]
