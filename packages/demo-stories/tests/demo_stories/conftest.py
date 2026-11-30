"""Fresh in-process worlds for the story tests."""

import pytest

from vibesoar_connectors_mock import MockSuite, build_suite
from vibesoar_connectors_mock.sources import SourceSuite, build_sources

from .support import NOW


@pytest.fixture
def suite() -> MockSuite:
    return build_suite(now=lambda: NOW)


@pytest.fixture
def sources() -> SourceSuite:
    return build_sources(now=lambda: NOW, generate=False)
