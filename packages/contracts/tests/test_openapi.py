import json
from collections import Counter
from pathlib import Path

import pytest
from openapi_spec_validator import validate
from pydantic import ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.cli import DEFAULT_FIXTURES, DEFAULT_OPENAPI
from vibesoar_contracts.fixtures import operation_examples, render_fixtures
from vibesoar_contracts.openapi import build_openapi
from vibesoar_contracts.routes import PATH_PARAMS, ROUTES, Route

REGENERATE = "run `pnpm --filter @vibesoar/contracts-ts generate`"


def test_openapi_is_a_valid_3_1_document() -> None:
    spec = build_openapi()
    assert spec["openapi"] == "3.1.0"
    validate(json.loads(json.dumps(spec)))


def test_committed_openapi_is_up_to_date() -> None:
    committed = json.loads(Path(DEFAULT_OPENAPI).read_text(encoding="utf-8"))
    assert committed == json.loads(json.dumps(build_openapi())), REGENERATE


def test_committed_fixtures_are_up_to_date() -> None:
    committed = json.loads(Path(DEFAULT_FIXTURES).read_text(encoding="utf-8"))
    assert committed == json.loads(render_fixtures()), REGENERATE


def test_operation_ids_and_method_paths_are_unique() -> None:
    ids = Counter(r.operation_id for r in ROUTES)
    pairs = Counter((r.method, r.path) for r in ROUTES)
    assert [k for k, n in ids.items() if n > 1] == []
    assert [k for k, n in pairs.items() if n > 1] == []


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: r.operation_id)
def test_path_params_are_typed(route: Route) -> None:
    assert set(route.path_params) <= set(PATH_PARAMS)


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: r.operation_id)
def test_every_mutation_documents_validation_and_auth_errors(route: Route) -> None:
    assert {401, 403, 422} <= set(route.all_errors)


@pytest.mark.parametrize("route", [r for r in ROUTES if r.body], ids=lambda r: r.operation_id)
def test_invalid_body_example_is_rejected(route: Route) -> None:
    example = operation_examples()[route.operation_id]
    body = route.body
    assert body is not None
    assert issubclass(body, ContractModel)
    if "invalidBody" in example:
        with pytest.raises(ValidationError):
            body.model_validate_json(json.dumps(example["invalidBody"]))
