# Demo connectors (`vibesoar_worker.demo`)

With `VIBESOAR_DEMO_CONNECTORS=mock` (default in `make dev` and docker compose, `none` in code) importing this package registers one `vibesoar_connectors_mock` suite per worker process with:

- the action engine (`actions.runtime.add_connector_factory`), which enrichment and playbooks share,
- UEBA (`ueba.runtime.add_connector_factory`),
- detection, unless `VIBESOAR_DETECTION_SIMULATOR` is set (the simulator replays a scenario into its own suite).

The mocks get the worker's secrets provider. Registration happens once per process (`install()` is idempotent). **Demo only.** Tests: `apps/worker/tests/demo/`.
