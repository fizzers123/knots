"""``content-baseline`` sends what the mock world's reference client sends, byte for byte,
and answers the same.

Before the cut-over (CN-021) the reference was the hand-written code client; since then it
is the shipped baseline as the mock world's own ``connect_suite`` builds it, which CN-013's
golden wire log proves equal to the deleted client for every case. Both run the same calls
against two identical fresh worlds. The recorder keeps method, path, sorted query, each
header with a hash of its value and the body hash: the two logs must be equal. This test
does it through the loader (its instance, transport and egress settings).
"""

from datetime import timedelta
from pathlib import Path

import pytest

from vibesoar_connector_sdk import (
    Connector,
    ConnectorError,
    ConnectorRegistry,
    DevFileSecretsProvider,
)
from vibesoar_connector_sdk.broker import run_marks
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS, EXAMPLE_QUERIES
from vibesoar_connectors_mock.remote import connect_sources, connect_suite, world_transport
from vibesoar_contracts.base import JsonValue
from vibesoar_worker import connectors

from .support import NOW, WORLD_URL, Recorder, Wire, loader, world_transport_for

REFERENCE = "reference"
CONTENT = connectors.ConnectorSource.CONTENT_BASELINE


def _by_id(found: list[Connector], connector_id: str) -> Connector:
    for connector in found:
        if getattr(connector, "connector_id", None) == connector_id:
            return connector
    raise KeyError(connector_id)


def _reference(secrets_file: Path, recorder: Recorder) -> tuple[list[Connector], list[Connector]]:
    transport = world_transport(WORLD_URL, DevFileSecretsProvider(secrets_file), transport=recorder)
    return list(connect_suite(transport).all()), list(connect_sources(transport).all())


async def _session(
    source: connectors.ConnectorSource | str,
    secrets_file: Path,
    baseline_dir: Path,
    tmp_path: Path,
) -> tuple[list[Wire], list[JsonValue]]:
    """One session's wire log and answers; a canary's dry run still reaches the product."""
    recorder = Recorder(world_transport_for(secrets_file, tmp_path, generate=True))
    if isinstance(source, connectors.ConnectorSource):
        built = loader(secrets_file, baseline_dir, recorder, source=source)
        suite, signal_sources = built.suite(), built.sources()
    else:
        suite, signal_sources = _reference(secrets_file, recorder)
    registry = ConnectorRegistry(redactor=DevFileSecretsProvider(secrets_file).redactor)
    endpoint = await registry.register(_by_id(suite, "defender-endpoint"))
    sources = ConnectorRegistry(redactor=DevFileSecretsProvider(secrets_file).redactor)
    xdr = await sources.register(_by_id(signal_sources, "defender-xdr"))
    answers: list[JsonValue] = []

    answers.append((await endpoint.health()).model_dump(mode="json"))
    for (cid, kind), query in sorted(EXAMPLE_QUERIES.items()):
        if cid == "defender-endpoint":
            result = await endpoint.query(kind, query)
            answers.append(result.model_dump(mode="json"))
    spec = registry.catalog.get("endpoint.isolate")
    params = spec.parse_params(EXAMPLE_ACTION_PARAMS["endpoint.isolate"])
    for dry_run, key in ((True, "cn014-dry-0001"), (False, "cn014-real-0001")):
        executed = await endpoint.execute(spec, params, dry_run=dry_run, idempotency_key=key)
        answers.append(executed.model_dump(mode="json"))
    with run_marks(testing=True):
        executed = await endpoint.execute(spec, params, dry_run=True, idempotency_key="cn014-t-1")
        answers.append(executed.model_dump(mode="json"))

    answers.append((await xdr.health()).model_dump(mode="json"))
    events = await xdr.fetch_events(NOW - timedelta(hours=6))
    answers.append([event.model_dump(mode="json") for event in events])
    return recorder.seen, answers


async def test_content_baseline_sends_and_answers_what_the_reference_does(
    secrets_file: Path, baseline_dir: Path, tmp_path: Path
) -> None:
    code_wire, code_answers = await _session(REFERENCE, secrets_file, baseline_dir, tmp_path)
    content_wire, content_answers = await _session(CONTENT, secrets_file, baseline_dir, tmp_path)
    assert len(code_wire) >= 9
    assert content_wire == code_wire
    assert content_answers == code_answers
    events = code_answers[-1]
    assert isinstance(events, list)
    assert events, "the world published alerts to compare"


async def test_a_testing_run_cannot_write_through_a_content_connector(
    secrets_file: Path, baseline_dir: Path, world: Recorder
) -> None:
    built = loader(secrets_file, baseline_dir, world)
    registry = ConnectorRegistry()
    endpoint = await registry.register(_by_id(built.suite(), "defender-endpoint"))
    spec = registry.catalog.get("endpoint.isolate")
    params = spec.parse_params(EXAMPLE_ACTION_PARAMS["endpoint.isolate"])
    with (
        run_marks(testing=True),
        pytest.raises(ConnectorError, match="testing_dry_run_only"),
    ):
        await endpoint.execute(spec, params, dry_run=False, idempotency_key="cn014-t-2")
    assert world.seen == []
