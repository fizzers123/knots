"""Connector definitions as content (ADR 0018, CN-011): the schema of ``connector.yaml``,
the safe loader, the compiler to ``plan.CompiledDefinition`` with its canonical hash, the
static guardrail suite and the structural diff. Pure code; nothing calls it at runtime
yet. See ``README.md`` in this folder.
"""

from vibesoar_connector_sdk.content.compiler import (
    Compilation,
    canonical_json,
    compile_definition,
    compile_document,
    compiled_sha256,
    parse_document,
    summarize,
    verify_compiled,
)
from vibesoar_connector_sdk.content.diff import StructuralDiff, diff_value, structural_diff
from vibesoar_connector_sdk.content.folder import (
    DefinitionFolder,
    folder_sha256,
    read_directory,
    read_folder,
)
from vibesoar_connector_sdk.content.guardrails import (
    DEFAULT_KINDS,
    GUARDRAILS,
    KindRegistry,
    PurityRequirements,
    purity_required,
    resolve_query_kind,
    run_guardrails,
)
from vibesoar_connector_sdk.content.refusals import (
    DefinitionRefusedError,
    Guardrail,
    Refusal,
    RefusalReason,
)
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connector_sdk.content.schema import DefinitionDocument

__all__ = [
    "DEFAULT_KINDS",
    "GUARDRAILS",
    "Compilation",
    "DefinitionDocument",
    "DefinitionFolder",
    "DefinitionRefusedError",
    "Guardrail",
    "KindRegistry",
    "PurityRequirements",
    "Refusal",
    "RefusalReason",
    "StructuralDiff",
    "canonical_json",
    "compile_definition",
    "compile_document",
    "compiled_sha256",
    "diff_value",
    "folder_sha256",
    "load_yaml",
    "parse_document",
    "purity_required",
    "read_directory",
    "read_folder",
    "resolve_query_kind",
    "run_guardrails",
    "structural_diff",
    "summarize",
    "verify_compiled",
]
