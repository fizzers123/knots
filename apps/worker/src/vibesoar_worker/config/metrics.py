"""The worker's metrics of configuration domains that are down (AN-049, NFR-15).

- ``vibesoar_worker_config_domain_unavailable{domain}``: 1 for every domain this process has
  nothing loadable of (RBAC included), read from the loader at scrape time;
- ``vibesoar_worker_config_refused_jobs_total{domain,task}``: the jobs refused for a down
  domain, by the domain and the task name.

Labels are domain ids and task names, both fixed vocabularies: never a job's arguments,
a ticket id or a value of a version.
"""

from collections.abc import Callable, Iterable

from prometheus_client import REGISTRY, Counter
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector

from vibesoar_contracts.config import ConfigDomainId

UNAVAILABLE_NAME = "vibesoar_worker_config_domain_unavailable"
UNAVAILABLE_DOCUMENTATION = "A configuration domain this worker has nothing loadable of (1)"

REFUSED = Counter(
    "vibesoar_worker_config_refused_jobs",
    "Worker jobs refused because a configuration domain they need is unavailable",
    ["domain", "task"],
)

UNKNOWN_TASK = "unknown"


class UnavailableCollector(Collector):
    """Reads the sources (one per runtime; tests add their own) at scrape time."""

    def __init__(self) -> None:
        self._sources: list[Callable[[], tuple[ConfigDomainId, ...]]] = []

    def add(self, source: Callable[[], tuple[ConfigDomainId, ...]]) -> None:
        self._sources.append(source)

    def remove(self, source: Callable[[], tuple[ConfigDomainId, ...]]) -> None:
        self._sources = [s for s in self._sources if s is not source]

    def describe(self) -> Iterable[Metric]:
        return []

    def collect(self) -> Iterable[Metric]:
        family = GaugeMetricFamily(UNAVAILABLE_NAME, UNAVAILABLE_DOCUMENTATION, labels=["domain"])
        down: set[ConfigDomainId] = set()
        for source in self._sources:
            down.update(source())
        for domain in ConfigDomainId:
            if domain in down:
                family.add_metric([domain.value], 1)
        yield family


COLLECTOR = UnavailableCollector()
REGISTRY.register(COLLECTOR)


def count_refusal(domains: Iterable[ConfigDomainId], task_name: str | None) -> None:
    task = task_name or UNKNOWN_TASK
    for domain in domains:
        REFUSED.labels(domain=domain.value, task=task).inc()


__all__ = ["COLLECTOR", "REFUSED", "UNAVAILABLE_NAME", "count_refusal"]
