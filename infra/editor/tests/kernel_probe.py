"""Inside the editor container (``docker exec -i <editor> /opt/knots/venv/bin/python -I -``):
start the image's one kernel spec as the Jupyter extension does and report, as one JSON
line, what the kernel can and cannot do. ``test_stack.py`` reads it.

    argv: <capability folder> <notebook file name>

Standard library and jupyter_client (in the image's venv) only.
"""

import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from jupyter_client.blocking.client import BlockingKernelClient
from jupyter_client.connect import write_connection_file

SPEC = Path("/usr/local/share/jupyter/kernels/knots-sandbox/kernel.json")
NETWORK = """
import socket
out = []
for family, kind in ((socket.AF_INET, socket.SOCK_STREAM), (socket.AF_INET6, socket.SOCK_STREAM),
                     (socket.AF_INET, socket.SOCK_DGRAM), (socket.AF_NETLINK, socket.SOCK_RAW)):
    try:
        socket.socket(family, kind).close()
        out.append("opened")
    except PermissionError:
        out.append("refused")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect("/tmp/x.sock")
    out.append("connected")
except PermissionError:
    out.append("refused")
except OSError:
    out.append("other")
print(",".join(out))
"""
FETCH = """
import knots
items = knots.fetch("alerts_v2", since=knots.cursor())
print(knots.tick().operation, len(items), all(len(i.sha256) == 64 for i in items))
"""
ENVIRONMENT = """
import os
print(",".join(sorted(os.environ)))
"""


def run(client: BlockingKernelClient, code: str) -> str:
    msg_id = client.execute(code, store_history=False)
    out: list[str] = []
    while True:
        msg = client.get_iopub_msg(timeout=30)
        if msg["parent_header"].get("msg_id") != msg_id:
            continue
        if msg["msg_type"] == "stream":
            out.append(str(msg["content"]["text"]))
        elif msg["msg_type"] == "error":
            out.append("error:" + str(msg["content"]["ename"]))
        elif msg["msg_type"] == "status" and msg["content"]["execution_state"] == "idle":
            return "".join(out).strip()


def main(folder: Path, notebook: str) -> dict[str, str]:
    spec = json.loads(SPEC.read_text())
    connection, _ = write_connection_file(
        str(Path(tempfile.mkdtemp()) / "connection.json"), key=secrets.token_hex(16).encode()
    )
    argv = [a.replace("{connection_file}", connection) for a in spec["argv"]]
    process = subprocess.Popen(argv, cwd=folder, stderr=subprocess.PIPE)  # noqa: S603 - the kernel spec's own argv, no shell
    client = BlockingKernelClient(connection_file=connection)
    client.load_connection_file()
    client.start_channels()
    try:
        client.wait_for_ready(timeout=60)
        run(client, f"__vsc_ipynb_file__ = {str(folder / notebook)!r}")
        return {
            "spec": str(spec["display_name"]),
            "network": run(client, NETWORK),
            "fetch": run(client, FETCH),
            "environment": run(client, ENVIRONMENT),
        }
    finally:
        client.stop_channels()
        process.terminate()
        process.wait(10)


if __name__ == "__main__":
    sys.stdout.write(json.dumps(main(Path(sys.argv[1]), sys.argv[2])) + "\n")
