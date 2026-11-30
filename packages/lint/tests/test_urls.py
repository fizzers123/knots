from typing import Final

from rule_probes import lines, python_findings

from vibesoar_lint import urls
from vibesoar_lint.catalog_rules import VL_4

API_MODULE: Final = "apps/api/src/vibesoar_api/intel/push.py"
WORKER_MODULE: Final = "apps/worker/src/vibesoar_worker/intel/push.py"


def test_the_bad_example_finds_both_literal_hosts() -> None:
    [bad] = VL_4.bad
    assert lines(python_findings(urls.url_findings, API_MODULE, bad.text)) == [1, 5]


def test_the_good_example_reads_the_host_from_settings() -> None:
    [good] = VL_4.good
    assert python_findings(urls.url_findings, API_MODULE, good.text) == []


def test_the_worker_is_covered_too() -> None:
    found = python_findings(urls.url_findings, WORKER_MODULE, 'URL = "wss://stream.example/x"\n')
    assert [finding.rule.id for finding in found] == ["VL-4"]


def test_a_docstring_a_bare_scheme_and_a_relative_path_pass() -> None:
    text = (
        '"""See https://docs.example/a for the protocol."""\n'
        'PREFIX = "https://"\n'
        'PATH = "/api/v1/tickets"\n'
        'def f(host: str) -> str:\n    return f"https://{host}/x"\n'
    )
    assert python_findings(urls.url_findings, API_MODULE, text) == []


def test_the_allowed_places_are_named_files_and_tests_lie_outside() -> None:
    text = 'URL = "http://127.0.0.1:8010"\n'
    for path in urls.ALLOWED:
        assert python_findings(urls.url_findings, path, text) == []
    for outside in (
        "apps/api/tests/intel/test_push.py",
        "packages/connector-sdk/src/vibesoar_connector_sdk/http.py",
        "packages/connectors-mock/src/vibesoar_connectors_mock/base.py",
    ):
        assert python_findings(urls.url_findings, outside, text) == []
    assert lines(python_findings(urls.url_findings, API_MODULE, text)) == [1]
