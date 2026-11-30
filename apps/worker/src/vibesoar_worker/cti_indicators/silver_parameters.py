"""The ``taxii-cti`` instance as Silver names it (AN-038, ADR 0030 CT1, CT4, CT5).

``silver-taxii-cti`` labels every row with its instance and collection. They come from the
``taxii-cti`` instance of the ``connectors`` version in force (``config/connectors``), never
from the notebook (``vibesoar_worker.silver_records.parameters``):

- ``instance_id``: ``instanceId`` (a slug), so the graph's ``cti.<instance>`` and the
  advisories follow it;
- ``collection_id``: the one id of ``readCollections`` (the collection the Bronze read
  names, ``{{ instance.readCollections | segment }}`` in a root-relative version);
- ``advisories``: whether that collection is one of ``advisoryCollections`` (CT5: the
  advisory step checks the same attribute again, both must agree);
- ``default_classification``: ``defaultClassification`` when the instance names it (CT4);
  without it the notebook's own default (``confidential``) stays;
- ``tlp_classification`` (AN-062): the TLP mapping of ``cti.yaml`` in the ``detection``
  version in force (``tlp.mapping``, TLP to classification), ``{}`` for a version without
  ``cti.yaml``. The version is the job's (``active_detection``), else the one this process
  loaded (:func:`install_detection`, the worker's configuration runtime); a process without
  a configuration runtime (a tool, a test) has the floors only.

Fails closed (:class:`ParametersRefusedError`, one code each): no version in force or no
enabled instance (``instance_not_configured``), no valid ``instanceId``
(``instance_id_invalid``), none or more than one read collection
(``read_collection_ambiguous``), a configuration runtime without a ``detection`` version
(``detection_not_loaded``), a mapping that names TLP:RED or maps a TLP below its floor
(``tlp_mapping_invalid``: the configuration's validation refuses both, DET5, so a version
in force never holds one; this is the check again). Only the source's Silver waits;
nothing is labelled with a guess. The notebook applies the floors itself as well, so a
mapping can only raise a classification there too.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Final, Protocol

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.cti import CTI_CONNECTOR, TLP_FLOOR, Tlp
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.detection.active import active_detection
from vibesoar_policy.config.detection.compiled import NO_CTI, CompiledDetection, CtiSettings
from vibesoar_worker.silver_records.parameters import JsonObject, ParametersRefusedError

NOT_CONFIGURED: Final = "instance_not_configured"
INSTANCE_ID_INVALID: Final = "instance_id_invalid"
READ_COLLECTION_AMBIGUOUS: Final = "read_collection_ambiguous"
DETECTION_NOT_LOADED: Final = "detection_not_loaded"
TLP_MAPPING_INVALID: Final = "tlp_mapping_invalid"
_SLUG: Final = re.compile(SLUG_PATTERN)
_RANK: Final = {c: n for n, c in enumerate(Classification)}

type DetectionSource = Callable[[], CompiledDetection | None]


class _Loaded(Protocol):
    @property
    def domain(self) -> ConfigDomainId: ...

    @property
    def compiled(self) -> object: ...


class _Snapshot(Protocol):
    """``vibesoar_worker.config``'s ``Snapshot`` (not imported: importing that package
    installs its ``policyVersion`` hook), as ``connectors.instances`` reads it."""

    @property
    def others(self) -> Sequence[_Loaded]: ...


_process_detection: DetectionSource | None = None


def collections(raw: str | None) -> tuple[str, ...]:
    """The ids of a comma-separated collections attribute, in order, each once."""
    if raw is None:
        return ()
    return tuple(dict.fromkeys(part.strip() for part in raw.split(",") if part.strip()))


def parameters_of(attributes: Mapping[str, str]) -> JsonObject:
    """The Silver parameters of an enabled instance's attributes. Raises
    :class:`ParametersRefusedError`."""
    instance_id = attributes.get("instanceId", "").strip()
    if not _SLUG.fullmatch(instance_id):
        raise ParametersRefusedError(INSTANCE_ID_INVALID)
    reads = collections(attributes.get("readCollections"))
    if len(reads) != 1:
        raise ParametersRefusedError(READ_COLLECTION_AMBIGUOUS)
    found: JsonObject = {
        "instance_id": instance_id,
        "collection_id": reads[0],
        "advisories": reads[0] in collections(attributes.get("advisoryCollections")),
    }
    default = attributes.get("defaultClassification")
    if default is not None:
        found["default_classification"] = default.strip()
    return found


def in_force() -> CompiledConnectors | None:
    from vibesoar_worker.connectors.instances import connectors_in_force

    return connectors_in_force()


def configured_instance_id(compiled: CompiledConnectors | None) -> str | None:
    """The ``instanceId`` of the enabled ``taxii-cti`` instance of ``compiled``, else
    ``None`` (no version, no instance, switched off or no valid id)."""
    found = None if compiled is None else compiled.instance(CTI_CONNECTOR)
    if found is None or not found.enabled:
        return None
    instance_id = found.attributes.get("instanceId", "").strip()
    return instance_id if _SLUG.fullmatch(instance_id) else None


def install_detection(source: DetectionSource | None) -> None:
    """The process's loaded ``detection`` version, for Silver runs outside a job (the
    Silver runtime's per-source tasks). The worker's wiring passes the configuration
    runtime's (``lambda: loaded_detection(config.loader.snapshot())``); ``None``
    uninstalls it."""
    global _process_detection
    _process_detection = source


def loaded_detection(snapshot: _Snapshot) -> CompiledDetection | None:
    """The ``detection`` version of a configuration snapshot, or ``None``."""
    for loaded in snapshot.others:
        if loaded.domain is ConfigDomainId.DETECTION and isinstance(
            loaded.compiled, CompiledDetection
        ):
            return loaded.compiled
    return None


def cti_settings_in_force() -> CtiSettings:
    """``cti.yaml`` of the ``detection`` version in force (:data:`NO_CTI` without one).
    Raises :class:`ParametersRefusedError` (``detection_not_loaded``) when this process has
    a configuration runtime that holds no ``detection`` version."""
    bound = active_detection()
    if bound is None and _process_detection is not None:
        bound = _process_detection()
        if bound is None:
            raise ParametersRefusedError(DETECTION_NOT_LOADED)
    return NO_CTI if bound is None else bound.cti_settings


def tlp_classification_of(settings: CtiSettings) -> JsonObject:
    """The notebook's ``tlp_classification`` from ``cti.yaml``'s mapping: TLP to
    classification, each at or above its floor. Raises :class:`ParametersRefusedError`
    (``tlp_mapping_invalid``) for TLP:RED or an entry below its floor (CT4, Q6)."""
    found: JsonObject = {}
    for tlp, classification in sorted(settings.tlp_mapping.items()):
        if tlp is Tlp.RED or _RANK[classification] < _RANK[TLP_FLOOR[tlp]]:
            raise ParametersRefusedError(TLP_MAPPING_INVALID)
        found[tlp.value] = classification.value
    return found


def taxii_parameters() -> JsonObject:
    """The parameters of ``silver-taxii-cti`` from the versions in force."""
    compiled = in_force()
    found = None if compiled is None else compiled.instance(CTI_CONNECTOR)
    if found is None or not found.enabled:
        raise ParametersRefusedError(NOT_CONFIGURED)
    named = parameters_of(found.attributes)
    named["tlp_classification"] = tlp_classification_of(cti_settings_in_force())
    return named


__all__ = [
    "DETECTION_NOT_LOADED",
    "INSTANCE_ID_INVALID",
    "NOT_CONFIGURED",
    "READ_COLLECTION_AMBIGUOUS",
    "TLP_MAPPING_INVALID",
    "DetectionSource",
    "collections",
    "configured_instance_id",
    "cti_settings_in_force",
    "in_force",
    "install_detection",
    "loaded_detection",
    "parameters_of",
    "taxii_parameters",
    "tlp_classification_of",
]
