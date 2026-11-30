"""``knots_config_version_info{domain,version}``: 1 for the version this process runs.

A collector reads the loaders' snapshots at scrape time. It describes no names, so the
API and the worker core can both register theirs in one interpreter (tests) without a
duplicate-name error; a real process has one loader.
"""

from collections.abc import Callable, Iterable

from prometheus_client import REGISTRY
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector

from vibesoar_contracts.config import ConfigDomainId

from .state import DOMAIN, Snapshot

NAME = "knots_config_version_info"
DOCUMENTATION = "The configuration version this process decides with (1), by domain and version"


class VersionCollector(Collector):
    def __init__(self) -> None:
        self._sources: list[tuple[Callable[[], Snapshot], ConfigDomainId]] = []

    def add(self, source: Callable[[], Snapshot], domain: ConfigDomainId = DOMAIN) -> None:
        self._sources.append((source, domain))

    def describe(self) -> Iterable[Metric]:
        return []

    def collect(self) -> Iterable[Metric]:
        family = GaugeMetricFamily(NAME, DOCUMENTATION, labels=["domain", "version"])
        for source, domain in self._sources:
            snapshot = source()
            if snapshot.available:
                version = "code" if snapshot.loaded is None else str(snapshot.loaded.version)
                family.add_metric([domain.value, version], 1)
        yield family


COLLECTOR = VersionCollector()
REGISTRY.register(COLLECTOR)
