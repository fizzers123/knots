# Demo connectors (`vibesoar_api.demo`)

Wires the simulated connectors of `vibesoar_connectors_mock` (VS-017) into the API process when `VIBESOAR_DEMO_CONNECTORS=mock`. `make dev` and docker compose set it by default; the code default is `none`, so tests and real deployments never get mocks by accident. **Demo only:** the mocks accept every call.

| Module | What it gets |
|---|---|
| `actions_api` | every mock, for `GET /actions` (catalog) and `GET /connectors` (health) |
| `access` | Defender for Endpoint, Entra PIM (device-scoped `directoryScopeId`) and CyberArk for JIT access |
| `firewall` | the FortiGate, registered when the app starts (`firewall.configure`) |

One suite per process: the API modules share its in-memory state. The worker builds its own (`vibesoar_worker.demo`), so a change made by a worker action (for example an isolation) is not seen by the API's mock and the other way round. That is a property of the mocks, not of the architecture: real connectors read the product.

The hook is `setup(app)` (discovered by `create_app`); creating more apps registers the suite once. Tests: `apps/api/tests/demo/`.
