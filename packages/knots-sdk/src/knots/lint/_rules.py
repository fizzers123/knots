"""The KNOTS content rules (``KL-<n>``). KL-1 to KL-11 are the structural floor: the checks
``knots.notebook`` had before AN-070 (and the same for action scripts), which the kernel
refuses to load without, so no waiver lifts them."""

from typing import Final

from knots.lint import _comments, _detection, _documents, _playbook
from knots.lint import _knots as nb
from knots.lint import _python as py
from knots.lint._model import ContentKind, Rule, RuleSet, Sample, Severity
from knots.lint._safety import SAFETY_CHECKS, SAFETY_RULES

NOTEBOOK: Final = ContentKind.NOTEBOOK
LEGACY_FLOW: Final = ContentKind.LEGACY_FLOW
SCRIPT: Final = ContentKind.ACTION_SCRIPT
NOTEBOOKS: Final = frozenset({NOTEBOOK, LEGACY_FLOW})
EVERYTHING: Final = frozenset({NOTEBOOK, LEGACY_FLOW, SCRIPT})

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
FLOW_META: Final = '{"name": "Defender XDR", "stage": "normalise", "sourceId": "defender-xdr"}'


def silver(*cells: str, knots: str = SILVER_META, stem: str = SILVER_STEM) -> Sample:
    return Sample(NOTEBOOK, cells, knots, stem)


def bronze(*cells: str) -> Sample:
    return Sample(NOTEBOOK, cells, BRONZE_META, BRONZE_STEM)


SILVER_CODE: Final = (
    "import knots\n"
    "\n"
    'for alert in knots.read("bronze.defender-xdr"):\n'
    '    knots.emit("silver.signals", alert)\n'
)
BRONZE_CODE: Final = 'import knots\n\nalerts = knots.fetch("alerts", since=knots.cursor())\n'
SILVER_EXAMPLE: Final = "capabilities/detection/silver/silver-defender-xdr.ipynb"
BRONZE_EXAMPLE: Final = "capabilities/detection/bronze/bronze-defender-xdr.ipynb"
DATASETS_EXAMPLE: Final = "capabilities/ticketing/silver/silver-tenable.ipynb"
SCRIPT_EXAMPLE: Final = "scripts/demo_connectors/defender-endpoint/actions/endpoint_isolate.py"

RULES: Final = (
    Rule(
        id=py.NOT_PYTHON,
        source="AN-070",
        severity=Severity.BLOCKING,
        title="The code is not plain Python",
        applies_to=EVERYTHING,
        fix=(
            "Write plain Python 3.13 and fix the syntax error at the line named: no IPython "
            "%magic and no !shell line, because the sandbox runs the cells as one Python "
            "file without a shell."
        ),
        example=SILVER_EXAMPLE,
        script_example=SCRIPT_EXAMPLE,
        why=(
            "The sandbox compiles every code cell as Python and has no shell; a magic or a "
            "shell escape would only fail at run time, in PROD."
        ),
        origin="ADR 0011 (flow notebooks), K12 (action scripts)",
        bad=silver("%pip install requests\n", SILVER_CODE),
        good=silver(SILVER_CODE),
        waivable=False,
    ),
    Rule(
        id=py.IMPORT_REFUSED,
        source="AN-070",
        severity=Severity.BLOCKING,
        title="An import outside the allowed modules",
        applies_to=EVERYTHING,
        fix=(
            "Import only the modules the message lists. Read data with knots.read and "
            "knots.fetch (a script with ctx.request) instead of a client library: the "
            "sandbox has no network, file system or process."
        ),
        example=SILVER_EXAMPLE,
        script_example=SCRIPT_EXAMPLE,
        why=(
            "Content may use the SDK, Pydantic and pure standard library modules only; the "
            "sandbox refuses the rest at run time, so the lint says it at the edit."
        ),
        origin="ADR 0011 (knots.notebook.ALLOWED_IMPORTS), K12 (script ALLOWED_MODULES)",
        bad=silver("import socket\n", SILVER_CODE),
        good=silver(SILVER_CODE),
        waivable=False,
    ),
    Rule(
        id=py.HOST_MODULE,
        source="AN-070",
        severity=Severity.BLOCKING,
        title="An import of a platform module of the SDK",
        applies_to=EVERYTHING,
        fix=(
            "Use the public SDK only: import knots in a notebook (from knots.act import "
            "action in an Act notebook, from knots.connector import ActionContext in a "
            "script). knots.sandbox, knots.testing, knots.kernel and the other host "
            "modules are platform code."
        ),
        example=SILVER_EXAMPLE,
        script_example=SCRIPT_EXAMPLE,
        why=(
            "The host modules (knots.notebook.FORBIDDEN_KNOTS) run the sandbox, the tests "
            "and the kernel; content that imports them could reach past its declaration."
        ),
        origin="ADR 0021 (knots.notebook.FORBIDDEN_KNOTS)",
        bad=silver("from knots.testing import run_flow\n", SILVER_CODE),
        good=silver(SILVER_CODE),
        waivable=False,
    ),
    Rule(
        id=py.STAGE_RETIRED,
        source="AN-070",
        severity=Severity.BLOCKING,
        title="A stage that is retired for new flows",
        applies_to=NOTEBOOKS,
        fix="Set metadata.knots.stage to normalise: ingest is Silver, like normalise.",
        example="flows/defender-xdr/flow.ipynb",
        why="The sync refuses a new flow with a retired stage (stage_retired).",
        origin="ADR 0019, LAYERS L2",
        bad=Sample(
            LEGACY_FLOW,
            ("import knots\n",),
            '{"name": "Defender XDR", "stage": "ingest", "sourceId": "defender-xdr"}',
        ),
        good=Sample(LEGACY_FLOW, ("import knots\n",), FLOW_META),
        aliases=(py.STAGE_RETIRED_CODE,),
        waivable=False,
    ),
    Rule(
        id=nb.METADATA_INVALID,
        source="NB-010",
        severity=Severity.BLOCKING,
        title="metadata.knots is not a notebook declaration",
        applies_to=frozenset({NOTEBOOK}),
        fix=(
            "Correct the metadata path the message names to the form of "
            "vibesoar_contracts.notebooks.NotebookMeta: kind, capability, source, inputs, "
            "outputs, requests."
        ),
        example=SILVER_EXAMPLE,
        why=(
            "The declaration is what the kernel enforces (requests, inputs, outputs); a "
            "notebook without a valid one cannot be checked or run."
        ),
        origin="NB-010, ADR 0021",
        bad=silver(
            SILVER_CODE,
            knots='{"kind": "silver", "capability": "marketing", "source": "defender-xdr"}',
        ),
        good=silver(SILVER_CODE),
        waivable=False,
    ),
    Rule(
        id=nb.KIND_MISMATCH,
        source="NB-010",
        severity=Severity.BLOCKING,
        title="The file name and metadata.knots.kind disagree",
        applies_to=frozenset({NOTEBOOK}),
        fix=(
            "Rename the file to the name the message gives, or set metadata.knots.kind to "
            "the kind its prefix says (bronze-, silver-, gold, decide-, act-, enrich-)."
        ),
        example=SILVER_EXAMPLE,
        why=(
            "The sync, the capability page and the promotion read the kind from the file "
            "name; a name that says another kind would mislabel the notebook."
        ),
        origin="NB-010, ADR 0021 ND14 and ND15",
        bad=silver(SILVER_CODE, stem="bronze-defender-xdr"),
        good=silver(SILVER_CODE),
        aliases=("kind_mismatch",),
        waivable=False,
    ),
    Rule(
        id=nb.NAME_NOT_LITERAL,
        source="NB-010",
        severity=Severity.BLOCKING,
        title="A request is not named by a string literal",
        applies_to=frozenset({NOTEBOOK}),
        fix=(
            'Call the SDK directly with the request name as a string literal: knots.fetch("'
            'alerts", since=since), or ctx.request("action") in an Act notebook. Import the '
            "SDK as import knots, never with *, and never pass knots or knots.fetch on."
        ),
        example=BRONZE_EXAMPLE,
        why=(
            "The lint and the review can only check a request they can see: a name built "
            "at run time could reach any request of the source."
        ),
        origin="NB-010 (request_name_not_literal)",
        bad=bronze('import knots\n\nname = "alerts"\nalerts = knots.fetch(name)\n'),
        good=bronze(BRONZE_CODE),
        aliases=("request_name_not_literal",),
        waivable=False,
    ),
    Rule(
        id=nb.REQUEST_UNDECLARED,
        source="NB-010",
        severity=Severity.BLOCKING,
        title="A request that metadata.knots.requests does not declare",
        applies_to=frozenset({NOTEBOOK}),
        fix=(
            "Call one of the declared requests the message lists, or declare the request in "
            "metadata.knots.requests (the source's reviewers see the declaration)."
        ),
        example=BRONZE_EXAMPLE,
        why="The kernel refuses an undeclared request at run time (request_undeclared).",
        origin="NB-010 (request_undeclared)",
        bad=bronze('import knots\n\nevidence = knots.fetch("evidence")\n'),
        good=bronze(BRONZE_CODE),
        aliases=("request_undeclared",),
        waivable=False,
    ),
    Rule(
        id=nb.INPUT_UNDECLARED,
        source="NB-010",
        severity=Severity.BLOCKING,
        title="knots.read of a dataset that metadata.knots.inputs does not declare",
        applies_to=frozenset({NOTEBOOK}),
        fix=(
            "Read one of the declared inputs the message lists, or declare the dataset in "
            "metadata.knots.inputs."
        ),
        example=DATASETS_EXAMPLE,
        why="The kernel refuses an undeclared input at run time (input_undeclared).",
        origin="NB-010 (input_undeclared)",
        bad=silver(
            'import knots\n\nfor alert in knots.read("bronze.sentinel"):\n'
            '    knots.emit("silver.signals", alert)\n'
        ),
        good=silver(SILVER_CODE),
        aliases=("input_undeclared",),
        waivable=False,
    ),
    Rule(
        id=nb.OUTPUT_UNDECLARED,
        source="NB-010",
        severity=Severity.BLOCKING,
        title="knots.emit to a dataset that metadata.knots.outputs does not declare",
        applies_to=frozenset({NOTEBOOK}),
        fix=(
            "Emit to one of the declared outputs the message lists, or declare the dataset "
            "in metadata.knots.outputs."
        ),
        example=DATASETS_EXAMPLE,
        why="The kernel refuses an undeclared output at run time (output_undeclared).",
        origin="NB-010 (output_undeclared)",
        bad=silver(
            'import knots\n\nfor alert in knots.read("bronze.defender-xdr"):\n'
            '    knots.emit("silver.entities", alert)\n'
        ),
        good=silver(SILVER_CODE),
        aliases=("output_undeclared",),
        waivable=False,
    ),
    Rule(
        id=py.UNREADABLE,
        source="AN-070",
        severity=Severity.BLOCKING,
        title="The file is not a notebook or a script",
        applies_to=EVERYTHING,
        fix=(
            "Save a notebook as Jupyter's nbformat 4 JSON (at most 2 MiB and 500 cells), a "
            "script as UTF-8 text of at most 64 KiB."
        ),
        example=SILVER_EXAMPLE,
        script_example=SCRIPT_EXAMPLE,
        why="Content KNOTS cannot read cannot be checked, so it never passes.",
        origin="AN-070",
        bad=Sample(NOTEBOOK, raw=b"%%bash\n"),
        good=silver(SILVER_CODE),
        waivable=False,
    ),
)

YAML_RULES: Final = (*_playbook.RULES, *_detection.RULES, *_documents.RULES)
YAML_CHECKS: Final = (_documents.check_yaml_readable, *_playbook.CHECKS, *_detection.CHECKS)

KNOTS_RULES: Final = RuleSet(
    tuple(
        sorted(
            (*RULES, *SAFETY_RULES, *YAML_RULES, _comments.RULE),
            key=lambda rule: int(rule.id.split("-")[1]),
        )
    ),
    (
        py.check_readable,
        py.check_python,
        nb.check_knots,
        *SAFETY_CHECKS,
        *YAML_CHECKS,
        _comments.check,
    ),
    designed=_playbook.DESIGNED,
)
