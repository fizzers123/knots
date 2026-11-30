"""The compiler: ``detection`` documents → ``CompiledDetection`` (FT-030), as the others.

:func:`compile_detection` reads the two documents of a version (``guardrails``,
``standing``) in this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. the safe YAML reader (no anchors, aliases, tags, directives, duplicate keys);
3. no ``config.*`` key anywhere (G17);
4. the strict schema, every error with its path;
5. the schema version of each document;
6. the compiled value, then every guardrail DET1 to DET5 on it.

It returns a :class:`CompiledDetection` or raises ``ConfigRefusedError`` with **every**
refusal of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline (``baseline/detection/*.yaml``) is version 1: ``standing.yaml`` is
KN-013's ``suppressions.yaml`` with the same seven rules, keys and values, and
``guardrails.yaml`` holds the demo values of ADR 0025 S3 (they govern only suppressions,
of which none exists before the domain). ``compile_baseline().to_json()`` equals the
golden snapshot ``packages/policy/tests/golden/detection-2026-11.json``.
"""

import re
from collections.abc import Mapping
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_contracts.suppressions import SuppressionOutcome
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.detection.compiled import (
    CompiledDetection,
    CtiSettings,
    RoleWidth,
    SocLeadStep,
    StandingRule,
    StandingTable,
    SuppressionGuardrails,
    frozen_outcomes,
)
from vibesoar_policy.config.detection.guardrails import check_compiled
from vibesoar_policy.config.detection.schema import (
    CtiDocument,
    GuardrailsDocument,
    StandingDocument,
)
from vibesoar_policy.config.detection.vocabulary import (
    DOCUMENTS,
    DOMAIN,
    OPTIONAL_DOCUMENTS,
    SCHEMA_VERSION,
)
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config"
BASELINE_FOLDER = ("baseline", "detection")
_DOCUMENT_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def _safe_name(name: str) -> str:
    return name if _DOCUMENT_NAME.match(name) else DOMAIN


def _size_refusals(files: Mapping[str, bytes]) -> list[Refusal]:
    total = 0
    for name in sorted(files):
        total += len(files[name])
        if total > MAX_DOCUMENT_BYTES:
            return [Refusal(_safe_name(name), R.TOO_LARGE)]
    return []


def _parse[M: DocumentModel](
    model: type[M], document: str, raw: bytes, refusals: list[Refusal]
) -> M | None:
    try:
        data = read_yaml(document, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(document, data)
        parsed = validate(model, document, data)
    except RecursionError:
        refusals.append(Refusal(document, R.TOO_LARGE))
        return None
    refusals.extend(pipeline)
    if isinstance(parsed, list):
        refusals.extend(parsed)
        return None
    return parsed


def _cti(document: CtiDocument | None) -> CtiSettings | None:
    if document is None:
        return None
    return CtiSettings(
        tlp_mapping=dict(document.tlp.mapping),
        outgoing_tlp=document.tlp.outgoing,
        rule_enabled=document.rule.enabled,
        high_from_confidence=document.rule.high_from_confidence,
    )


def _build(
    guardrails: GuardrailsDocument, standing: StandingDocument, cti: CtiDocument | None = None
) -> CompiledDetection:
    s = guardrails.suppressions
    lead = s.approvals.soc_lead
    return CompiledDetection(
        guardrails=SuppressionGuardrails(
            severities=tuple(s.severities),
            outcomes=frozen_outcomes(
                {
                    SuppressionOutcome.SUPPRESS: s.outcomes.suppress,
                    SuppressionOutcome.DOWNGRADE: s.outcomes.downgrade,
                }
            ),
            max_days=s.expiry.max_days,
            renewal_window_days=s.expiry.renewal.window_days,
            max_renewals=s.expiry.renewal.max_renewals,
            widths={
                role: RoleWidth(width=w.width, max_entities=w.max_entities, max_days=w.max_days)
                for role, w in s.widths.items()
            },
            peer_roles=tuple(s.approvals.peer),
            soc_lead=SocLeadStep(
                width_at_least=lead.width_at_least,
                days_above=lead.days_above,
                service_tiers=tuple(lead.service_tiers),
                preview_above_per_day=lead.preview_above_per_day,
            ),
            max_active=s.limits.max_active,
            max_active_per_source=s.limits.max_active_per_source,
            request_lapse_hours=s.limits.request_lapse_hours,
            volume_review_per_day=s.limits.volume_review_per_day,
            lookback_days=s.review.lookback_days,
        ),
        standing=StandingTable(
            rules=tuple(
                StandingRule(
                    id=r.id,
                    reason=r.reason,
                    outcome=r.outcome,
                    sources=tuple(r.sources),
                    kinds=tuple(r.kinds),
                    severities=tuple(r.severities),
                    categories=tuple(r.categories),
                    entity_prefixes=tuple(r.entity_prefixes),
                    title_prefixes=tuple(r.title_prefixes),
                )
                for r in standing.rules
            )
        ),
        cti=_cti(cti),
    )


def compile_detection(files: Mapping[str, bytes]) -> CompiledDetection:
    """Compile the documents of one ``detection`` version (``{"guardrails": <bytes>, ...}``)."""
    refusals = _size_refusals(files)
    if refusals:
        raise ConfigRefusedError(refusals)
    known = (*DOCUMENTS, *OPTIONAL_DOCUMENTS)
    refusals += [
        Refusal(_safe_name(name), R.UNKNOWN_DOCUMENT) for name in files if name not in known
    ]
    refusals += [Refusal(name, R.MISSING_DOCUMENT) for name in DOCUMENTS if name not in files]
    if refusals:
        raise ConfigRefusedError(refusals)
    guardrails = _parse(GuardrailsDocument, "guardrails", files["guardrails"], refusals)
    standing = _parse(StandingDocument, "standing", files["standing"], refusals)
    cti = _parse(CtiDocument, "cti", files["cti"], refusals) if "cti" in files else None
    if refusals or guardrails is None or standing is None:
        raise ConfigRefusedError(refusals or [Refusal(DOMAIN, R.EMPTY_DOCUMENT)])
    wrong = [
        Refusal(f"{name}.schemaVersion", R.SCHEMA_VERSION, Guardrail.G1)
        for name, version in (
            ("guardrails", guardrails.schema_version),
            ("standing", standing.schema_version),
            *((("cti", cti.schema_version),) if cti is not None else ()),
        )
        if version != SCHEMA_VERSION
    ]
    if wrong:
        raise ConfigRefusedError(wrong)
    compiled = _build(guardrails, standing, cti)
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def load_compiled(text: str | bytes) -> CompiledDetection:
    """A stored compiled value, validated and checked by every guardrail again (G16)."""
    try:
        compiled = CompiledDetection.model_validate_json(text)
    except ValueError:
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents, ``baseline/detection/<name>.yaml`` of this package."""
    folder = resources.files(BASELINE_PACKAGE).joinpath(*BASELINE_FOLDER)
    return {name: folder.joinpath(f"{name}.yaml").read_bytes() for name in DOCUMENTS}


@cache
def compile_baseline() -> CompiledDetection:
    """The shipped baseline, compiled once per process: version 1."""
    return compile_detection(baseline_documents())
