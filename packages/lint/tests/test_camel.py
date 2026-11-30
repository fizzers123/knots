import ast
from typing import Final

from lint_repository import ROOT

from vibesoar_lint import camel
from vibesoar_lint.catalog_rules import VL_7
from vibesoar_lint.findings import Finding
from vibesoar_lint.repository import python_paths

BASE: Final = "packages/contracts/src/vibesoar_contracts/base.py"
CTI: Final = "packages/contracts/src/vibesoar_contracts/cti.py"
ROUTES: Final = "packages/contracts/src/vibesoar_contracts/routes.py"
SAMPLE: Final = "packages/contracts/src/vibesoar_contracts/sample.py"
HEADER: Final = (
    "from pydantic import AwareDatetime, BaseModel, ConfigDict, Field\n"
    "from vibesoar_contracts.base import ContractModel\n"
)
TAXII: Final = (
    "from pydantic import BaseModel, ConfigDict\n"
    "class TaxiiModel(BaseModel):\n"
    '    model_config = ConfigDict(extra="ignore", frozen=True)\n'
    "class TaxiiEnvelope(TaxiiModel):\n    more: bool = False\n"
)
QUIET_ROUTES: Final = "from vibesoar_contracts.base import ContractModel\nROUTES = ()\n"


def program(sample: str, routes: str = QUIET_ROUTES) -> list[Finding]:
    texts = {
        BASE: (ROOT / BASE).read_text(encoding="utf-8"),
        CTI: TAXII,
        ROUTES: routes,
        SAMPLE: HEADER + sample,
    }
    return camel.camel_findings({path: ast.parse(text) for path, text in texts.items()})


def found_lines(sample: str, routes: str = QUIET_ROUTES) -> list[tuple[str, int]]:
    offset = HEADER.count("\n")
    return [
        (finding.path, finding.line - offset if finding.path == SAMPLE else finding.line)
        for finding in program(sample, routes)
    ]


def test_the_bad_example_finds_the_plain_model_and_the_snake_case_alias() -> None:
    [bad] = VL_7.bad
    assert found_lines(bad.text) == [(SAMPLE, 1), (SAMPLE, 6)]


def test_the_good_example_is_camel_case() -> None:
    [good] = VL_7.good
    assert found_lines(good.text) == []


def test_a_subclass_cannot_switch_the_generator_off() -> None:
    sample = (
        "class Loud(ContractModel):\n    model_config = ConfigDict(alias_generator=None)\n"
        "class Louder(Loud):\n    x: int\n"
        "class Spread(ContractModel):\n    model_config = ConfigDict(**{})\n"
        "class Kept(ContractModel):\n    model_config = ConfigDict(frozen=True)\n"
    )
    assert found_lines(sample) == [(SAMPLE, 1), (SAMPLE, 3), (SAMPLE, 5)]


def test_an_alias_must_be_a_camel_case_literal() -> None:
    sample = (
        "NAME = 'firstSeen'\n"
        "class A(ContractModel):\n"
        "    a: int = Field(alias='from')\n"
        "    b: int = Field(serialization_alias='first_seen')\n"
        "    c: int = Field(validation_alias=NAME)\n"
    )
    assert found_lines(sample) == [(SAMPLE, 4), (SAMPLE, 5)]


def test_the_taxii_exemption_holds_only_while_no_route_or_body_carries_it() -> None:
    assert found_lines("class Plain(ContractModel):\n    x: int\n") == []
    routes = "from vibesoar_contracts.cti import TaxiiEnvelope\nROUTES = (TaxiiEnvelope,)\n"
    assert found_lines("", routes) == [(ROUTES, 2)]
    nested = (
        "from vibesoar_contracts.cti import TaxiiEnvelope\n"
        "class Feed(ContractModel):\n    page: TaxiiEnvelope | None = None\n"
    )
    assert [line for _, line in found_lines(nested)] == [3]


def test_the_contract_routes_must_exist() -> None:
    texts = {BASE: (ROOT / BASE).read_text(encoding="utf-8")}
    found = camel.camel_findings({path: ast.parse(text) for path, text in texts.items()})
    assert [finding.message for finding in found] == ["the contract routes are gone"]


def test_the_contracts_pass() -> None:
    paths = [path for path in python_paths(ROOT) if path.startswith(camel.CONTRACTS)]
    trees = {path: ast.parse((ROOT / path).read_bytes()) for path in paths}
    assert camel.camel_findings(trees) == []
    contracts = camel.collect(
        [s for p, t in trees.items() if (s := camel.contract_module(p, t)) is not None]
    )
    models = [key for key in contracts.classes if contracts.is_model(key)]
    assert len(models) > 500
    assert "vibesoar_contracts.cti.TaxiiEnvelope" in models
