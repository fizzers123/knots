"""The parameters a source's Silver notebook takes from the configuration in force (AN-038).

A record notebook names its source's instance in its rows (``silver-taxii-cti``:
``instance_id``, ``collection_id``, ``advisories``, ``default_classification``). Those are
configuration, the ``connectors`` instance (``config/connectors``), never content: the
notebook's ``parameters`` cell holds only defaults for its own tests. So a PROD run, its
shadow and a canary's Silver step (:func:`vibesoar_worker.silver_records.runner.run_records`
with ``configured=True``) get them from the version in force through the source's provider:

- ``taxii-cti``: :func:`vibesoar_worker.cti_indicators.silver_parameters.taxii_parameters`.

A source without a provider gets none (every other source: nothing changes). A provider
that cannot name the instance refuses (:class:`ParametersRefusedError` with a reason
code): the run fails closed, writes nothing and is tried again like any failed run, and
only that source's Silver lags (NFR-12). A TEST run (the scenarios, the TEST pipeline)
never reads PROD's configuration: it runs on the notebook's defaults.

Only the names the notebook's ``parameters`` cell declares are passed, with the type of its
default (``knots.notebook.Notebook.check_parameters``).
"""

from collections.abc import Callable, Mapping
from typing import Final

from pydantic import JsonValue

JsonObject = dict[str, JsonValue]
Provider = Callable[[], JsonObject]


class ParametersRefusedError(Exception):
    """The configuration in force does not name the source's instance: ``code`` says why
    (an id, never a value)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _taxii() -> JsonObject:
    from vibesoar_worker.cti_indicators.silver_parameters import taxii_parameters

    return taxii_parameters()


PROVIDERS: Final[Mapping[str, Provider]] = {"taxii-cti": _taxii}
"""The sources whose Silver rows name their instance, and where the values come from."""


def for_source(source: str, providers: Mapping[str, Provider] | None = None) -> JsonObject:
    """The parameters of ``source``'s Silver notebook from the configuration in force:
    ``{}`` for a source without a provider. Raises :class:`ParametersRefusedError`."""
    provider = (PROVIDERS if providers is None else providers).get(source)
    return {} if provider is None else provider()


def declared_only(given: Mapping[str, JsonValue], declared: Mapping[str, object]) -> JsonObject:
    """The names of ``given`` that the notebook's ``parameters`` cell declares."""
    return {name: value for name, value in given.items() if name in declared}


__all__ = [
    "PROVIDERS",
    "JsonObject",
    "ParametersRefusedError",
    "Provider",
    "declared_only",
    "for_source",
]
