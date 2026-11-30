"""Kernel start-up of the authoring container (``make notebooks``, KN-031).

IPython runs this file in every kernel JupyterLab starts (``ipython_kernel_config.py``).
It gives ``knots.batch()`` the synthetic sample of the notebook's source, so the cells of
a notebook can be run one by one. The kernel starts in the notebook's folder: in a
capability folder (``capabilities/<capability>/``, NB-060) the notebook is the one
JupyterLab names for the kernel (``JPY_SESSION_NAME``) and the source its
``metadata.knots.source``; in an old flow folder it is ``metadata.knots.sourceId`` of
``flow.ipynb``. The sample is ``samples/<source>.json`` (the batch the TEST pipeline gives
that source). What the
cells emit is collected in ``knots_sample.result`` (``signals``, ``ignored``,
``rejected``, as in ``knots.testing``); ``knots_sample.reset()`` starts again.

This is for trying a notebook out. The gate is the test: ``make notebook-test
NAME=<capability>/<stem>`` on the host (``flow-test <flow>`` in a terminal for a flow).
Only one name is added to the kernel's namespace (``knots_sample``), so a flow that
forgets an import fails here as it does in KNOTS.
"""


def _knots_authoring() -> object:
    import json
    import os
    from pathlib import Path

    from knots import Json, JsonObject, _backend
    from knots.testing import FlowResult, Lookups, _MemoryBackend

    samples = Path(os.environ.get("KNOTS_SAMPLES", "/home/knots/work/samples"))

    def _read(path: Path) -> JsonObject:
        loaded: Json = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}

    def _get(value: Json, key: str) -> Json:
        return value.get(key) if isinstance(value, dict) else None

    def _objects(value: Json) -> dict[str, JsonObject]:
        if not isinstance(value, dict):
            return {}
        return {k: v for k, v in value.items() if isinstance(v, dict)}

    def _source() -> Json:
        """``metadata.knots.source`` of the kernel's notebook in a capability folder, else
        ``metadata.knots.sourceId`` of ``flow.ipynb`` (an old flow folder)."""
        named = Path(os.environ.get("JPY_SESSION_NAME", "")).name
        if named.endswith(".ipynb") and (Path.cwd() / named).is_file():
            found = _get(_get(_read(Path.cwd() / named), "metadata"), "knots")
            return _get(found, "source")
        found = _get(_get(_read(Path.cwd() / "flow.ipynb"), "metadata"), "knots")
        return _get(found, "sourceId")

    class Sample:
        """The sample batch of this kernel's flow and what its cells emitted."""

        def __init__(self) -> None:
            self.source: str | None = None
            self.path: Path | None = None
            self.batch: list[JsonObject] = []
            self._backend: _MemoryBackend | None = None
            self.reset()

        def reset(self) -> None:
            """Load the sample again and forget what was emitted."""
            self.source, self.path, self.batch = None, None, []
            lookups: Json = None
            try:
                source = _source()
                if isinstance(source, str):
                    self.source = source
                    path = samples / f"{source}.json"
                    if path.is_file():
                        sample = _read(path)
                        items = sample.get("batch")
                        if isinstance(items, list):
                            self.batch = [i for i in items if isinstance(i, dict)]
                        lookups = sample.get("lookups")
                        self.path = path
            except (OSError, ValueError):
                pass
            fakes = Lookups(
                hosts=_objects(_get(lookups, "hosts")), services=_objects(_get(lookups, "services"))
            )
            self._backend = _MemoryBackend([dict(i) for i in self.batch], {}, fakes)
            _backend.install(self._backend)

        @property
        def result(self) -> FlowResult:
            return self._backend.result if self._backend is not None else FlowResult()

        def __repr__(self) -> str:
            where = self.path if self.path is not None else "no sample (empty batch)"
            result = self.result
            return (
                f"<knots sample of {self.source or 'no source here'}: {len(self.batch)} items "
                f"from {where}; emitted {len(result.signals)} signals, "
                f"{len(result.ignored)} ignored, {len(result.rejected)} rejected>"
            )

    return Sample()


knots_sample = _knots_authoring()
del _knots_authoring
