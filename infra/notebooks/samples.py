"""Synthetic sample batches for the authoring container (``make notebooks``, KN-031).

    uv run python infra/notebooks/samples.py <out dir>

One file per source, ``<sourceId>.json``: exactly the batch the TEST pipeline gives a
flow of that source (``vibesoar_worker.flows.pipeline.synthetic_batch``: one busy hour of
the source's simulated items, malformed ones included; synthetic staff reports for the
portal; a synthetic work item and inventory for the CMDB enrichment), the worker's
standard parameters and, for the enrichment, the synthetic inventory its lookups see.
Generated from seeds, offline; never data from a source.
"""

import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import JsonValue

from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.flows import FlowStage, FlowVersionStatus
from vibesoar_worker.flows import pipeline
from vibesoar_worker.flows.enrichment import CMDB_SOURCE
from vibesoar_worker.flows.normaliser import directory_parameters
from vibesoar_worker.flows.store import VersionRef

PORTAL = "portal"


def _ref(stage: FlowStage, source_id: str) -> VersionRef:
    return VersionRef(
        flow_id="sample",
        version=1,
        commit_sha="0" * 40,
        notebook_sha256="0" * 64,
        test_sha256="0" * 64,
        stage=stage,
        source_id=source_id,
        status=FlowVersionStatus.IN_TEST,
    )


def samples() -> dict[str, dict[str, JsonValue]]:
    found: dict[str, dict[str, JsonValue]] = {}
    sources = [*build_sources(generate=False).ids(), PORTAL]
    for source_id in sources:
        batch: list[JsonValue] = list(
            pipeline.synthetic_batch(_ref(FlowStage.NORMALISE, source_id))
        )
        found[source_id] = {
            "sourceId": source_id,
            "stage": FlowStage.NORMALISE.value,
            "batch": batch,
            "parameters": directory_parameters(),
        }
    inventory = pipeline.SYNTHETIC_INVENTORY
    cmdb: list[JsonValue] = list(pipeline.synthetic_batch(_ref(FlowStage.ENRICH, CMDB_SOURCE)))
    found[CMDB_SOURCE] = {
        "sourceId": CMDB_SOURCE,
        "stage": FlowStage.ENRICH.value,
        "batch": cmdb,
        "parameters": {},
        "lookups": {
            "hosts": {k: dict(v) for k, v in inventory.hosts.items()},
            "services": {k: dict(v) for k, v in inventory.services.items()},
        },
    }
    return found


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        sys.stderr.write("usage: samples.py <out dir>\n")
        return 2
    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    found = samples()
    for source_id, sample in found.items():
        path = out / f"{source_id}.json"
        path.write_text(json.dumps(sample, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    sys.stdout.write(f"Sample batches in {out}: {', '.join(sorted(found))}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
