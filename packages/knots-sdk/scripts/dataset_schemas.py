"""Generate the SDK's copy of the dataset schemas (``knots/dataset_schemas.json``, NB-036).

The JSON schema of every Silver and Gold record model of ``vibesoar_contracts``, in
validation mode with the JSON names, without titles and descriptions. ``knots.datasets``
validates a notebook's emits with it inside the sandbox, which never reads the contracts.
A schema with a keyword ``knots._schema`` does not understand, or a time field that is
not an ``AwareDatetime``, or a model that does not strip strings (``ContractModel``),
fails the generation.

    uv run python packages/knots-sdk/scripts/dataset_schemas.py          # write
    uv run python packages/knots-sdk/scripts/dataset_schemas.py --check  # exit 1 on drift

``packages/knots-sdk/tests/test_dataset_schemas.py`` fails when the shipped file holds other
JSON (its layout is Prettier's: run ``pnpm exec prettier --write`` on it after writing).
"""

import datetime
import json
import sys
from typing import Final

from knots._schema import KEYWORDS
from knots.datasets import SCHEMAS_FILE
from pydantic import AwareDatetime, BaseModel, JsonValue

from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.silver import SILVER_DATASETS

DROPPED: Final = frozenset({"title", "description", "default", "examples"})
"""Documentation only: what the validator never reads (and so never drifts on)."""
NESTED: Final = frozenset({"properties", "$defs"})


class GenerationError(ValueError):
    pass


def _clean(node: JsonValue, where: str) -> JsonValue:
    if isinstance(node, list):
        return [_clean(n, where) for n in node]
    if not isinstance(node, dict):
        return node
    found: dict[str, JsonValue] = {}
    for key, value in node.items():
        if key in DROPPED:
            continue
        if key in NESTED and isinstance(value, dict):
            found[key] = {name: _clean(child, f"{where}.{name}") for name, child in value.items()}
            continue
        if key not in KEYWORDS:
            msg = f"{where}: the validator does not know the keyword {key}"
            raise GenerationError(msg)
        found[key] = _clean(value, where)
    return found


def _aware_times(model: type[BaseModel], where: str) -> None:
    """Every time field is an ``AwareDatetime`` (the validator asks for a time zone)."""
    for name, info in model.model_fields.items():
        text = repr(info.annotation)
        if "datetime.datetime" in text and AwareDatetime.__name__ not in text:
            msg = f"{where}.{name}: a time field is an AwareDatetime"
            raise GenerationError(msg)
        args = getattr(info.annotation, "__args__", ())
        if datetime.datetime in args:
            msg = f"{where}.{name}: a time field is an AwareDatetime"
            raise GenerationError(msg)


def schemas() -> dict[str, JsonValue]:
    """Every dataset's schema by reference, sorted."""
    models: dict[str, type[BaseModel]] = {
        f"silver.{name}": dataset.record for name, dataset in SILVER_DATASETS.items()
    }
    for capability, contract in CAPABILITY_CONTRACTS.items():
        for dataset in contract.datasets:
            models[f"gold.{capability.value}.{dataset.name}"] = dataset.record
    found: dict[str, JsonValue] = {}
    for ref, model in sorted(models.items()):
        _aware_times(model, ref)
        if model.model_config.get("str_strip_whitespace") is not True:
            msg = f"{ref}: the validator strips strings as a ContractModel does"
            raise GenerationError(msg)
        schema: JsonValue = model.model_json_schema(by_alias=True, mode="validation")
        found[ref] = _clean(schema, ref)
    return found


def render() -> str:
    document = {
        "generatedBy": "packages/knots-sdk/scripts/dataset_schemas.py",
        "datasets": schemas(),
    }
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def same(text: str, current: str) -> bool:
    """The shipped copy holds the same JSON (Prettier may lay it out its own way)."""
    try:
        return bool(json.loads(current) == json.loads(text))
    except ValueError:
        return False


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        current = SCHEMAS_FILE.read_text(encoding="utf-8") if SCHEMAS_FILE.exists() else ""
        if not same(text, current):
            sys.stderr.write(f"{SCHEMAS_FILE.name} differs from the contracts: regenerate it\n")
            return 1
        return 0
    SCHEMAS_FILE.write_text(text, encoding="utf-8")
    sys.stdout.write(f"wrote {SCHEMAS_FILE.name}: {len(json.loads(text)['datasets'])} datasets\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
