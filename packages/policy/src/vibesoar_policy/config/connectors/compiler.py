"""The compiler: ``connectors`` documents → ``CompiledConnectors`` (FT-061), as the SLA's.

:func:`compile_connectors` reads the two documents of a version (``instances``,
``providers``) in this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. the safe YAML reader (no anchors, aliases, tags, directives, duplicate keys);
3. no ``config.*`` key anywhere (G17);
4. the strict schema, every error with its path;
5. the schema version of each document;
6. the compiled value, then every guardrail CON1 to CON4 on it.

It returns a :class:`CompiledConnectors` or raises ``ConfigRefusedError`` with **every**
refusal of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline (``baseline/connectors/*.yaml``) is today's instances without a
change: every content connector on the mock world (the deployment's
``VIBESOAR_MOCK_WORLD_URL``), tenant ``prod``, slot ``api-token`` → ``<id>/api-token``,
the lakehouse's OAuth client, and the step providers the demo seeds into
``step_providers``. ``compile_baseline().to_json()`` equals the golden snapshot
``packages/policy/tests/golden/connectors-2026-11.json``.
"""

import re
from collections.abc import Mapping
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_contracts.enums import Step
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.connectors.compiled import (
    CompiledConnectors,
    CompiledConnectorsSnapshot,
    Endpoint,
    Instance,
    OAuth,
)
from vibesoar_policy.config.connectors.guardrails import check_compiled
from vibesoar_policy.config.connectors.schema import InstancesDocument, ProvidersDocument
from vibesoar_policy.config.connectors.vocabulary import DOCUMENTS, DOMAIN, SCHEMA_VERSION
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config"
BASELINE_FOLDER = ("baseline", "connectors")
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


def _one_spelling(url: str | None) -> str | None:
    """One spelling per URL: ``https://a.example/`` is ``https://a.example``."""
    return None if url is None else url.rstrip("/")


def _build(instances: InstancesDocument, providers: ProvidersDocument) -> CompiledConnectors:
    return CompiledConnectors(
        instances={
            cid: Instance(
                connector_id=cid,
                endpoint=Endpoint(
                    deployment=spec.endpoint.deployment,
                    url=_one_spelling(spec.endpoint.url),
                ),
                tenant=spec.tenant,
                secret_refs=dict(spec.secrets),
                oauth=None
                if spec.oauth is None
                else OAuth(
                    client_id=spec.oauth.client_id,
                    token_path=spec.oauth.token_path,
                    token_url=spec.oauth.token_url,
                    scope=spec.oauth.scope,
                    grant_encoding=spec.oauth.grant_encoding,
                ),
                attributes=dict(spec.attributes),
                enabled=spec.enabled,
            )
            for cid, spec in instances.instances.items()
        },
        providers={
            capability: {
                Step.DETECT: steps.detect,
                Step.INVESTIGATE: steps.investigate,
                Step.ACT: steps.act,
            }
            for capability, steps in providers.capabilities.items()
        },
    )


def compile_connectors(files: Mapping[str, bytes]) -> CompiledConnectors:
    """Compile the documents of one ``connectors`` version (``{"instances": <bytes>, ...}``)."""
    refusals = _size_refusals(files)
    if refusals:
        raise ConfigRefusedError(refusals)
    refusals += [
        Refusal(_safe_name(name), R.UNKNOWN_DOCUMENT) for name in files if name not in DOCUMENTS
    ]
    refusals += [Refusal(name, R.MISSING_DOCUMENT) for name in DOCUMENTS if name not in files]
    if refusals:
        raise ConfigRefusedError(refusals)
    instances = _parse(InstancesDocument, "instances", files["instances"], refusals)
    providers = _parse(ProvidersDocument, "providers", files["providers"], refusals)
    if refusals or instances is None or providers is None:
        raise ConfigRefusedError(refusals or [Refusal(DOMAIN, R.EMPTY_DOCUMENT)])
    wrong = [
        Refusal(f"{name}.schemaVersion", R.SCHEMA_VERSION, Guardrail.G1)
        for name, version in (
            ("instances", instances.schema_version),
            ("providers", providers.schema_version),
        )
        if version != SCHEMA_VERSION
    ]
    if wrong:
        raise ConfigRefusedError(wrong)
    compiled = _build(instances, providers)
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def load_compiled(text: str | bytes) -> CompiledConnectors:
    """A stored compiled value, validated and checked by every guardrail again (G16)."""
    try:
        compiled = CompiledConnectors.from_snapshot(
            CompiledConnectorsSnapshot.model_validate_json(text)
        )
    except ValueError:
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents, ``baseline/connectors/<name>.yaml`` of this package."""
    folder = resources.files(BASELINE_PACKAGE).joinpath(*BASELINE_FOLDER)
    return {name: folder.joinpath(f"{name}.yaml").read_bytes() for name in DOCUMENTS}


@cache
def compile_baseline() -> CompiledConnectors:
    """The shipped baseline, compiled once per process: today's instances and providers."""
    return compile_connectors(baseline_documents())
