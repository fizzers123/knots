"""A flow's ``repositoryPath`` is a folder in ``flows/`` or the notebook that continues it
in ``capabilities/`` (ND13), exactly as the database's ``ck_flows_repository_path`` allows:
``GET /flows`` must never fail on a moved flow or a Silver or Gold notebook flow."""

import re

import pytest

from vibesoar_contracts.flows import FLOW_REPOSITORY_PATH, Flow


@pytest.mark.parametrize(
    "path",
    [
        "flows/simple-detection/",
        "capabilities/detection/gold.ipynb",
        "capabilities/firewall_policy/silver-fortigate.ipynb",
        "capabilities/ticketing/silver-servicenow-cmdb.ipynb",
        "capabilities/detection/gold/gold.ipynb",
        "capabilities/firewall_policy/silver/silver-fortigate.ipynb",
        "capabilities/identity/decide/decide-identity-sod.ipynb",
        "capabilities/ticketing/enrich/enrich-service-context.ipynb",
    ],
)
def test_a_flow_folder_or_a_capability_notebook_is_a_repository_path(path: str) -> None:
    assert re.fullmatch(FLOW_REPOSITORY_PATH, path)


@pytest.mark.parametrize(
    "path",
    [
        "flows/simple-detection",
        "capabilities/detection/gold",
        "capabilities/unknown/gold.ipynb",
        "capabilities/detection/../gold.ipynb",
        "capabilities/detection/Gold.ipynb",
        "capabilities/detection/sub/gold.ipynb",
        "capabilities/detection/bronze/bronze-sentinel.ipynb",
        "capabilities/detection/act/act-defender-endpoint-endpoint-isolate.ipynb",
        "capabilities/detection/gold/gold/gold.ipynb",
        "/flows/simple-detection/",
    ],
)
def test_anything_else_is_refused(path: str) -> None:
    assert re.fullmatch(FLOW_REPOSITORY_PATH, path) is None


def test_the_flow_model_uses_the_pattern() -> None:
    field = Flow.model_fields["repository_path"]
    patterns = [getattr(m, "pattern", None) for m in field.metadata]
    assert FLOW_REPOSITORY_PATH in patterns
