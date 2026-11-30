"""Loading the active RBAC version in one process, and shadow evaluation (CF-021, ADR 0017).

The same core runs in every API and worker process. Its files are kept byte-identical in
``vibesoar_api.config_runtime.core`` and ``vibesoar_worker.config.core`` (the two apps
never import each other; a test compares the copies). Imports inside the core are
relative, so a copy needs no edit.

- ``settings``: the poll interval (at most 5 s), the shadow flush, the integrity sweep;
- ``content``: the content repository at a commit (the version's access suite, the sweep);
- ``verify``: the pure checks of a load: the hash, the guardrails, the access suite;
- ``state``: what a process has loaded, as one immutable ``Snapshot``;
- ``loader``: polls ``config_activations``, verifies, swaps, reports (``config_loads``,
  ``config.loaded``, ``config.load_refused``, the version ``degraded``);
- ``shadow``: the candidate decides next to PROD; counts only, flushed per minute;
- ``in_flight``: approvals in flight keep the stricter requirement (CF-T13);
- ``metrics``: ``knots_config_version_info{domain,version}``.
"""
