"""KNOTS Simple Identity Governance: the decision specs (SM-012, ADR 0016).

Two decision points of the capability ``identity`` (stage ``assess``), both
``fail_closed``: without a promoted flow, or when a run fails, the assessment is
``unknown`` with risk ``high`` and the registered default is not used.

``identity_sod`` (flow ``flows/simple-sod``)
    The segregation-of-duties check of a portal access request (``ticket:ACC-REQ-…``).
    KNOTS (``vibesoar_api.portal``) builds the context from its own data::

        {"entitlementId": "payments-release", "entitlementKind": "application_role",
         "riskClass": "high",
         "holdings": [{"entitlementId": "payments-entry", "heldSince": null}],
         "catalogConflicts": ["gg-zh-client-advisory", "payments-entry"]}

    ``holdings`` are the other catalog entitlements the person holds (``heldSince``) or
    has requested (``heldSince`` null); ``catalogConflicts`` is what the KNOTS catalog
    declares (the default's rule). The flow decides with its own matrix (parameters).

``identity_jml`` (flow ``flows/simple-jml``)
    The proposal of a joiner, mover or leaver work item (``ticket:ACC-JNR|MVR|LVR-…``)::

        {"lifecycle": "joiner" | "mover" | "leaver",
         "templateId": "finance-accountant", "templateGroupIds": [...],      # joiner
         "fromTemplateId": ..., "fromTemplateGroupIds": [...],                # mover
         "toTemplateId": ..., "toTemplateGroupIds": [...],                    # mover
         "held": [{"entitlementId": "gg-zh-finance", "kind": "directory_group"}]}

    The flow proposes what to grant and what to remove, as findings. A person approves
    the work item; nothing is granted or removed by the flow (the identity module's plan
    and the four-eyes rules are unchanged).

The defaults below are today's Python rules (the KNOTS catalog's conflicts, the role
templates), the same as the shipped flows' parameters give. They document the
equivalence and are tested; at runtime a fail-closed point never uses them.

This module runs in the confined scenario child too (``decisions.discover_specs``):
it imports the contracts and the decisions module only.
"""

from collections.abc import Sequence
from typing import Final

from pydantic import JsonValue

from vibesoar_contracts.decisions import AssessmentRecord, DecisionInput, Finding, Verdict
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows.decisions import DecisionSpec, register

MAX_FINDINGS: Final = 50
RISKS: Final = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL)
PRIVILEGED_RISKS: Final = frozenset({RiskClass.HIGH, RiskClass.CRITICAL})

SOD_CONFLICT: Final = "sod_conflict"
PRIVILEGED: Final = "privileged_entitlement"
INPUT_MISSING: Final = "input_missing"
GRANT: Final = "grant_proposed"
REMOVAL: Final = "removal_proposed"
NOTHING: Final = "nothing_to_change"
MORE: Final = "more_proposed"

SOD_KINDS: Final = frozenset({SOD_CONFLICT, PRIVILEGED, INPUT_MISSING})
SOD_KEYS: Final = frozenset(
    {
        "identity.sod.conflict_held",
        "identity.sod.conflict_requested",
        "identity.sod.privileged",
        "identity.sod.input_missing",
    }
)
JML_KINDS: Final = frozenset({GRANT, REMOVAL, PRIVILEGED, NOTHING, MORE, INPUT_MISSING})
JML_KEYS: Final = frozenset(
    {
        "identity.jml.grant",
        "identity.jml.grant_birthright",
        "identity.jml.removal",
        "identity.jml.removal_outside_role",
        "identity.jml.removal_leaver",
        "identity.jml.privileged",
        "identity.jml.nothing",
        "identity.jml.more",
        "identity.jml.input_missing",
    }
)
"""The finding kinds and message keys a flow may use at both points (ADR 0016: no free text)."""

LIFECYCLES: Final = frozenset({"joiner", "mover", "leaver"})


def _text(value: JsonValue | None) -> str | None:
    return value if isinstance(value, str) and value else None


def _ids(value: JsonValue | None) -> list[str] | None:
    if not isinstance(value, list):
        return None
    return [v for v in value if isinstance(v, str) and v]


def _objects(value: JsonValue | None) -> list[dict[str, JsonValue]] | None:
    if not isinstance(value, list):
        return None
    return [v for v in value if isinstance(v, dict)]


def _risk(value: JsonValue | None) -> RiskClass | None:
    return next((r for r in RISKS if r.value == value), None)


def _highest(classes: Sequence[RiskClass]) -> RiskClass:
    return max(classes, key=RISKS.index, default=RiskClass.LOW)


def _input_missing(subject: str, prefix: str) -> AssessmentRecord:
    return AssessmentRecord(
        subject=subject,
        verdict=Verdict.UNKNOWN,
        risk_class=RiskClass.HIGH,
        findings=[
            Finding(
                kind=INPUT_MISSING,
                severity=RiskClass.HIGH,
                message_key=f"identity.{prefix}.input_missing",
            )
        ],
    )


def sod_default(item: DecisionInput) -> AssessmentRecord:
    """Today's rule (the portal catalog's ``sod_conflicts_with``, both directions): every
    held or requested entitlement the catalog declares a conflict with is a conflict. A
    held one makes the verdict ``reject``, a requested one ``review``; a conflict-free
    request is ``acceptable`` unless its entitlement is high or critical (``review``)."""
    context = item.context
    entitlement = _text(context.get("entitlementId"))
    risk = _risk(context.get("riskClass"))
    holdings = _objects(context.get("holdings"))
    declared = _ids(context.get("catalogConflicts"))
    if entitlement is None or risk is None or holdings is None or declared is None:
        return _input_missing(item.subject, "sod")
    findings: list[Finding] = []
    held = False
    for holding in sorted(holdings, key=lambda h: str(h.get("entitlementId"))):
        other = _text(holding.get("entitlementId"))
        if other is None or other not in declared:
            continue
        since = _text(holding.get("heldSince"))
        fields: dict[str, str | bool | int | float] = {
            "entitlementId": entitlement,
            "conflictsWith": other,
        }
        if since is not None:
            fields["heldSince"] = since
            held = True
        findings.append(
            Finding(
                kind=SOD_CONFLICT,
                severity=RiskClass.HIGH,
                message_key="identity.sod.conflict_held"
                if since is not None
                else "identity.sod.conflict_requested",
                fields=fields,
            )
        )
    conflicts = bool(findings)
    if risk in PRIVILEGED_RISKS:
        findings.append(
            Finding(
                kind=PRIVILEGED,
                severity=risk,
                message_key="identity.sod.privileged",
                fields={"entitlementId": entitlement, "riskClass": risk.value},
            )
        )
    if conflicts:
        verdict = Verdict.REJECT if held else Verdict.REVIEW
        risk_class = _highest([RiskClass.HIGH, risk])
    else:
        verdict = Verdict.REVIEW if risk in PRIVILEGED_RISKS else Verdict.ACCEPTABLE
        risk_class = risk
    return AssessmentRecord(
        subject=item.subject,
        verdict=verdict,
        risk_class=risk_class,
        findings=findings[:MAX_FINDINGS],
    )


def _held(context: dict[str, JsonValue]) -> list[tuple[str, str]] | None:
    raw = _objects(context.get("held"))
    if raw is None:
        return None
    found: dict[str, str] = {}
    for entry in raw:
        key = _text(entry.get("entitlementId"))
        if key is not None:
            found[key] = _text(entry.get("kind")) or "directory_group"
    return sorted(found.items())


def _finding(kind: str, key: str, entitlement: str, what: str) -> Finding:
    return Finding(
        kind=kind,
        severity=RiskClass.LOW if kind == GRANT else RiskClass.MEDIUM,
        message_key=key,
        fields={"entitlementId": entitlement, "entitlementKind": what},
    )


def _capped(findings: list[Finding]) -> list[Finding]:
    if len(findings) <= MAX_FINDINGS:
        return findings
    kept = findings[: MAX_FINDINGS - 1]
    more = Finding(
        kind=MORE,
        severity=RiskClass.MEDIUM,
        message_key="identity.jml.more",
        fields={"count": len(findings) - len(kept)},
    )
    return [*kept, more]


def jml_default(item: DecisionInput) -> AssessmentRecord:
    """Today's plans: a joiner gets the role template's groups they do not hold; a mover
    the new template's missing groups, and loses the old template's groups the new one
    does not have; a leaver loses everything held. Always ``review``: a person approves."""
    context = item.context
    lifecycle = _text(context.get("lifecycle"))
    held = _held(context)
    if lifecycle not in LIFECYCLES or held is None:
        return _input_missing(item.subject, "jml")
    holding = {key for key, _ in held}
    findings: list[Finding] = []
    if lifecycle == "leaver":
        findings = [_finding(REMOVAL, "identity.jml.removal_leaver", k, w) for k, w in held]
    else:
        to_key = "templateGroupIds" if lifecycle == "joiner" else "toTemplateGroupIds"
        target = _ids(context.get(to_key))
        if target is None:
            return _input_missing(item.subject, "jml")
        grants = sorted(set(target) - holding)
        findings = [_finding(GRANT, "identity.jml.grant", g, "directory_group") for g in grants]
        if lifecycle == "mover":
            old = set(_ids(context.get("fromTemplateGroupIds")) or [])
            drop = sorted((old - set(target)) & holding)
            findings += [
                _finding(REMOVAL, "identity.jml.removal", g, "directory_group") for g in drop
            ]
    if not findings:
        findings = [
            Finding(kind=NOTHING, severity=RiskClass.LOW, message_key="identity.jml.nothing")
        ]
    capped = _capped(findings)
    return AssessmentRecord(
        subject=item.subject,
        verdict=Verdict.REVIEW,
        risk_class=_highest([f.severity for f in capped]),
        findings=capped,
    )


_SOD_SYNTHETIC: Final[tuple[tuple[str, dict[str, JsonValue]], ...]] = (
    (
        "ticket:ACC-REQ-900001",
        {
            "entitlementId": "synthetic-release",
            "entitlementKind": "application_role",
            "riskClass": "high",
            "holdings": [{"entitlementId": "synthetic-entry", "heldSince": None}],
            "catalogConflicts": ["synthetic-entry"],
        },
    ),
    (
        "ticket:ACC-REQ-900002",
        {
            "entitlementId": "synthetic-viewer",
            "entitlementKind": "application_role",
            "riskClass": "low",
            "holdings": [],
            "catalogConflicts": [],
        },
    ),
)
_JML_SYNTHETIC: Final[tuple[tuple[str, dict[str, JsonValue]], ...]] = (
    (
        "ticket:ACC-JNR-900001",
        {
            "lifecycle": "joiner",
            "templateId": "synthetic-role",
            "templateGroupIds": ["synthetic-office", "synthetic-team"],
            "held": [],
        },
    ),
    (
        "ticket:ACC-LVR-900001",
        {
            "lifecycle": "leaver",
            "held": [
                {"entitlementId": "synthetic-office", "kind": "directory_group"},
                {"entitlementId": "synthetic-viewer", "kind": "application_role"},
            ],
        },
    ),
)

register(
    DecisionSpec(
        point=DecisionPoint.IDENTITY_SOD,
        default=sod_default,
        finding_kinds=SOD_KINDS,
        message_keys=SOD_KEYS,
        synthetic_inputs=_SOD_SYNTHETIC,
    )
)
register(
    DecisionSpec(
        point=DecisionPoint.IDENTITY_JML,
        default=jml_default,
        finding_kinds=JML_KINDS,
        message_keys=JML_KEYS,
        synthetic_inputs=_JML_SYNTHETIC,
    )
)
