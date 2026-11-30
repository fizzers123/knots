"""The publish step of sightings back to the CTI platform (ADR 0030 CT6, AN-034).

Importing it (the worker imports every task module at start) registers
:class:`SightingPublisher` (connector id ``cti-sightings``), which implements
``cti.publish_objects`` over the definitions ``taxii-cti-publish`` and ``taxii-cti``, with
the action engine: a sighting's run, once approved, executes through
``vibesoar.actions.execute_run`` like every action run. See ``README.md``.
"""

from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.cti_publish.publisher import SightingPublisher, build_publisher

_registered = False


def register() -> None:
    """Add the publisher to the action engine once per process."""
    global _registered
    if not _registered:
        actions_runtime.add_connector_factory(build_publisher)
        _registered = True


register()

__all__ = ["SightingPublisher", "build_publisher", "register"]
