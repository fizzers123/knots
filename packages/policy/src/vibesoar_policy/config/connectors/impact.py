"""What a ``connectors`` version changes, as the structural diff of the impact report (FT-061).

The diff compares the compiled instances and step providers, never the text. Each line is

- ``wider`` when KNOTS would reach somewhere new or as someone new: a **new instance**, a
  **new endpoint** (base URL or deployment endpoint), a new OAuth token route or client, a
  new tenant or attribute, a slot mapped to another secret reference, an instance switched
  on, or a **step provider switched** (a capability's step done by another product). The
  promotion gate then needs the owner approval (``gate.owner_approval_needed``: any wider
  line). This is the backlog's rule "a new instance or a new base URL needs the owner
  approval", and FT-022's "owner approval as every provider switch";
- ``narrower`` when an instance is removed or switched off: KNOTS reaches less.

A secret reference is shown as a short hash (``ref:1a2b3c4d``), never as its text: the
diff says that a slot now maps elsewhere, as ADR 0018's UI shows "api-token (mapped)".
Nobody gains or loses a permission: the people list of the report is always empty.
"""

import hashlib
import re

from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.enums import Capability
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Instance
from vibesoar_policy.config.connectors.guardrails import STEPS

W = ImpactDirection.WIDER
N = ImpactDirection.NARROWER


_DIFF_VALUE = re.compile(r"^[A-Za-z0-9_.,:/\[\] -]{0,200}$")


def reference_label(reference: str) -> str:
    return "ref:" + hashlib.sha256(reference.encode()).hexdigest()[:8]


def _safe(text: str) -> str:
    """``text`` if a diff value may show it (``DiffValue``), else its short hash."""
    return (
        text
        if _DIFF_VALUE.fullmatch(text)
        else "h:" + hashlib.sha256(text.encode()).hexdigest()[:8]
    )


def _line(
    path: str, before: str | None, after: str | None, direction: ImpactDirection
) -> ImpactDiffLine:
    return ImpactDiffLine(
        area=ImpactArea.CONNECTOR_INSTANCE,
        path=path,
        before=before,
        after=after,
        direction=direction,
    )


def _oauth_label(instance: Instance) -> str | None:
    oauth = instance.oauth
    if oauth is None:
        return None
    route = oauth.token_url.removeprefix("https://") if oauth.token_url else oauth.token_path
    encoding = "" if oauth.grant_encoding == "form" else " json"
    return _safe(f"{oauth.client_id} {route} {oauth.scope or ''}{encoding}".strip())


def _instance_lines(cid: str, was: Instance | None, now: Instance | None) -> list[ImpactDiffLine]:
    base = f"instances.{cid}"
    if was is None:
        return [] if now is None else [_line(base, None, _safe(now.endpoint.label), W)]
    if now is None:
        return [_line(base, _safe(was.endpoint.label), None, N)]
    lines: list[ImpactDiffLine] = []
    if was.endpoint != now.endpoint:
        lines.append(
            _line(f"{base}.endpoint", _safe(was.endpoint.label), _safe(now.endpoint.label), W)
        )
    if was.tenant != now.tenant:
        lines.append(_line(f"{base}.tenant", was.tenant, now.tenant, W))
    for slot in sorted(set(was.secret_refs) | set(now.secret_refs)):
        before, after = was.secret_refs.get(slot), now.secret_refs.get(slot)
        if before == after:
            continue
        lines.append(
            _line(
                f"{base}.secrets.{slot}",
                None if before is None else reference_label(before),
                None if after is None else reference_label(after),
                N if after is None else W,
            )
        )
    if was.oauth != now.oauth:
        lines.append(_line(f"{base}.oauth", _oauth_label(was), _oauth_label(now), W))
    for name in sorted(set(was.attributes) | set(now.attributes)):
        before, after = was.attributes.get(name), now.attributes.get(name)
        if before != after:
            lines.append(
                _line(
                    f"{base}.attributes.{name}",
                    "set" if before else None,
                    "changed" if after else None,
                    W,
                )
            )
    if was.enabled != now.enabled:
        lines.append(
            _line(
                f"{base}.enabled",
                str(was.enabled).lower(),
                str(now.enabled).lower(),
                W if now.enabled else N,
            )
        )
    return lines


def structural_diff(before: CompiledConnectors, after: CompiledConnectors) -> list[ImpactDiffLine]:
    """Every change of where KNOTS reaches and who provides a step, in a stable order."""
    lines: list[ImpactDiffLine] = []
    for cid in sorted(set(before.instances) | set(after.instances)):
        lines.extend(_instance_lines(cid, before.instance(cid), after.instance(cid)))
    for capability in Capability:
        for step in STEPS:
            was = before.provider_for(capability, step)
            now = after.provider_for(capability, step)
            if was != now:
                lines.append(
                    ImpactDiffLine(
                        area=ImpactArea.STEP_PROVIDER,
                        path=f"providers.capabilities.{capability.value}.{step.value}",
                        before=was,
                        after=now,
                        direction=W,
                    )
                )
    return lines
