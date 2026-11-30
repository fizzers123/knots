"""JupyterLab of the KNOTS authoring container (``make notebooks``, KN-031).

Local only: the port is published on 127.0.0.1 by ``run.sh``; token authentication is
required (a random token per start, ``JUPYTER_TOKEN``), the server refuses to start
without one. No update checks, no news feed, no extension manager (NFR-01). Notebooks
are saved without outputs, so no sample record ever lands in git (Jupyter Server keeps
its checkpoints in the container's /tmp, never next to the flows). Kernels talk over
Unix sockets in /tmp (the ``ipc`` transport), not TCP ports. The Host header must be
localhost or a loopback IP (no remote access). Terminals stay on: flow-test runs in one.
"""

import os

TOKEN_MIN_LENGTH = 32


def _strip_outputs(model: dict[str, object], **kwargs: object) -> None:
    """Pre-save hook: code cells without outputs and execution counts."""
    content = model.get("content")
    if model.get("type") != "notebook" or not isinstance(content, dict):
        return
    cells = content.get("cells")
    for cell in cells if isinstance(cells, list) else []:
        if isinstance(cell, dict) and cell.get("cell_type") == "code":
            cell["outputs"] = []
            cell["execution_count"] = None


_token = os.environ.get("JUPYTER_TOKEN", "")
if len(_token) < TOKEN_MIN_LENGTH:
    raise SystemExit("JUPYTER_TOKEN must be set (at least 32 characters): use make notebooks")

c = get_config()
c.ServerApp.ip = "0.0.0.0"  # noqa: S104 - inside the container; published on 127.0.0.1 only
c.ServerApp.port = 8888
c.ServerApp.open_browser = False
c.ServerApp.root_dir = "/home/knots/work"
c.ServerApp.allow_remote_access = False
c.ServerApp.allow_origin = ""
c.ServerApp.terminals_enabled = True
c.IdentityProvider.token = _token
c.PasswordIdentityProvider.allow_password_change = False
c.LabApp.check_for_updates_class = "jupyterlab.NeverCheckForUpdate"
c.LabApp.news_url = None
c.LabApp.extension_manager = "readonly"
c.FileContentsManager.pre_save_hook = _strip_outputs
c.FileContentsManager.delete_to_trash = False
c.KernelManager.transport = "ipc"
