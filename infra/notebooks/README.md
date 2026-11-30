# Authoring container for notebooks (KN-031, NB-060)

A local JupyterLab for platform admins who write the notebooks of `capabilities/` ([ADR 0021](../../docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md), [capabilities/README.md](../../capabilities/README.md); flows before it, [ADR 0011](../../docs/adr/0011-jupyter-notebook-flows-for-the-data-flow.md)). Not part of the product, not a compose service, not in the profile `full`. The notebook editor of ADR 0022 (`infra/editor/`, the edit page) is the product's way to change a notebook; this container is for trying one out on a laptop.

```sh
make notebooks         # samples, wheelhouse, image, container; prints the URL with the token
make notebooks-down    # stop it
```

| File | What |
|---|---|
| `run.sh` | `up` and `down`, called by the Makefile. Publishes on `127.0.0.1:${NOTEBOOKS_PORT:-8888}` only, a new `secrets.token_urlsafe(32)` token per start, runs as the host user with a read-only root file system, `/tmp` as tmpfs, no capabilities, `no-new-privileges`, 2 GB, 512 processes. Mounts `capabilities/` (read-write, NB-060), `template/` and the samples (read only), nothing else |
| `Dockerfile` | `python:3.13.18-slim-trixie`; everything from the wheelhouse with `--no-index --require-hashes`, built with `--network=none` (works with the legacy builder: no `COPY --chmod`, every copied file goes through a `context` stage that runs `chmod -R u=rwX,go=rX`, AN-087 and AN-095; the wheels stay in the first stage) |
| `requirements.in`, `requirements.txt` | JupyterLab 4.6.4 and the SDK's dependencies, compiled with hashes and constrained to `uv.lock` (same pydantic, pytest, coverage, ipykernel, pyzmq as the worker); the command to regenerate is in `requirements.in`. The SDK itself is a wheel built from `packages/knots-sdk` |
| `jupyter_server_config.py` | token required (at least 32 characters, else no start), Host header checked (`allow_remote_access = False`), no update check, no news feed, read-only extension manager, kernels over Unix sockets, notebooks saved without outputs |
| `ipython_kernel_config.py`, `authoring.py` | every kernel gets `knots.batch()` = the synthetic sample of its notebook's source and one name, `knots_sample` (`result`, `reset()`); no history file. In a capability folder the notebook is the one JupyterLab names for the kernel (`JPY_SESSION_NAME`) and the source its `metadata.knots.source`; in an old flow folder the `sourceId` of `flow.ipynb` |
| `flow_test.py` | `flow-test [NAME\|PATH ...]` in a JupyterLab terminal: `knots.harness.measure` in process, one fresh interpreter per flow, same output as `make flow-test`. Flow folders only (the old template); a notebook of a capability folder is tested on the host with `make notebook-test NAME=<capability>/<stem>` |
| `samples.py` | `<sourceId>.json` in `${NOTEBOOKS_SAMPLES:-~/.cache/knots/notebook-samples}` (outside the repository, so prettier and ruff never see them): for every mock source, the portal and the CMDB enrichment, exactly the TEST pipeline's batch (`vibesoar_worker.flows.pipeline.synthetic_batch`), the worker's parameters and the synthetic inventory. Run on the host, offline |
| `template/detection/` | the template since NB-060, a capability folder: `capability.yaml`, the Silver notebook `silver-defender-xdr.ipynb` with its test `tests/test_silver_defender_xdr.py` (100 % coverage) and its scenarios, as `capabilities/detection/` ships them |
| `template/example-flow/`, `template/connectors/` | the templates before NB-060 (a flow, a connector action), kept as long as the legacy flow and connector folders, which NB-090 removes |

## Offline

`run.sh` checks the wheelhouse `vendor/notebook-wheels` (git-ignored) against `requirements.txt` without network first and downloads only when wheels are missing (the first run, or a changed `requirements.txt`). The SDK wheel is built from the uv cache. The image build has no network, so the base image must be present (`docker pull` once, or `docker save`/`docker load` for an air-gapped machine). Inside, JupyterLab needs no network: assets are in the wheel, no update check, no news, no extension manager. The container keeps Docker's default network (a published port needs one); it holds synthetic data only.

## In process, not in the sandbox

`flow-test` runs the test in the container's own process: the flow sandbox (Landlock ABI 6+, seccomp, resource limits; `vibesoar_worker.flows.sandbox`) needs the worker's launcher. The measurement is the same (`knots.harness`), so a flow that passes here passes in the sandbox unless it does something the sandbox forbids (network, files, subprocesses), which the import check already refuses. `make flow-test NAME=<flow>` on the host runs the sandboxed version; the sync in KNOTS runs it again on the committed files, and only that report counts for promotion.

The template is tested in the sandbox like every notebook: `uv run python -m vibesoar_worker.notebooks test --root infra/notebooks/template detection/silver-defender-xdr` (its test at 100 % and its scenarios; the scenarios need `VIBESOAR_TEST_DATABASE_URL`). One notebook of `capabilities/`: `make notebook-test NAME=<capability>/<stem>`. The old flow template: `uv run python -m vibesoar_worker.flows test --root infra/notebooks/template example-flow`.
