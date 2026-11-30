"""The samples and example paths the safety rules (AN-072) share: the paved road each
rule's message points to."""

from typing import Final

from knots.lint._model import ContentKind, Sample

NOTEBOOK: Final = ContentKind.NOTEBOOK
LEGACY_FLOW: Final = ContentKind.LEGACY_FLOW
SCRIPT: Final = ContentKind.ACTION_SCRIPT
EVERYTHING: Final = frozenset({NOTEBOOK, LEGACY_FLOW, SCRIPT})

SILVER_EXAMPLE: Final = "capabilities/detection/silver/silver-defender-xdr.ipynb"
BRONZE_EXAMPLE: Final = "capabilities/detection/bronze/bronze-defender-xdr.ipynb"
NAMED_ERRORS_EXAMPLE: Final = "capabilities/identity/silver/silver-active-directory.ipynb"
DECIDE_EXAMPLE: Final = "capabilities/ueba/decide/decide-sample-score.ipynb"
SCRIPT_EXAMPLE: Final = "scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py"

SILVER_META: Final = (
    '{"kind": "silver", "capability": "detection", "source": "defender-xdr", '
    '"inputs": [{"dataset": "bronze.defender-xdr"}], "outputs": ["silver.signals"]}'
)
SILVER_STEM: Final = "silver-defender-xdr"
BRONZE_META: Final = (
    '{"kind": "bronze_intake", "capability": "detection", "source": "defender-xdr", '
    '"requests": {"alerts": {}}}'
)
BRONZE_STEM: Final = "bronze-defender-xdr"
DECIDE_META: Final = '{"kind": "decide", "capability": "ueba", "decisionPoint": "sample_score"}'
DECIDE_STEM: Final = "decide-sample-score"

SILVER_HEAD: Final = 'import knots\n\nfor alert in knots.read("bronze.defender-xdr"):\n'
SILVER_CODE: Final = SILVER_HEAD + '    knots.emit("silver.signals", alert)\n'
BRONZE_CODE: Final = 'import knots\n\nalerts = knots.fetch("alerts", since=knots.cursor())\n'

SCRIPT_HEAD: Final = "from knots.connector import ActionContext, Refused\n\n\n"
SCRIPT_CODE: Final = (
    SCRIPT_HEAD + "def run(ctx: ActionContext) -> None:\n"
    "    done = []\n"
    '    for device in ctx.params["deviceIds"]:\n'
    '        found = ctx.request("machines_by_name", name=ctx.entity_key(device))\n'
    "        if not found.items:\n"
    '            raise Refused("not_found")\n'
    "        done.append(device)\n"
    '    ctx.result(targets=done, message="isolated", data={"isolated": len(done)})\n'
)


def silver(*cells: str) -> Sample:
    return Sample(NOTEBOOK, cells, SILVER_META, SILVER_STEM)


def bronze(*cells: str) -> Sample:
    return Sample(NOTEBOOK, cells, BRONZE_META, BRONZE_STEM)


def decide(*cells: str) -> Sample:
    return Sample(NOTEBOOK, cells, DECIDE_META, DECIDE_STEM)


def script(*parts: str) -> Sample:
    return Sample(SCRIPT, parts)
