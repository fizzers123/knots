"""AN-080: the identity reconciler's process logs through the one value-free setup.

``python -m vibesoar_api.identity`` runs against a server that refuses the connection,
with a marker in the database URL's user, password and database name. Every line the
process writes is read: each is one JSON object of the shared formatter, the failed pass
is named by its class and reason code, and no line carries the marker, the host or the
driver's text.
"""

import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time

RUN_SECONDS = 6.0


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def test_the_reconcilers_error_line_carries_no_text() -> None:
    marker = f"cid{secrets.token_hex(8)}"
    url = f"postgresql://user_{marker}:{marker}@127.0.0.1:{_free_port()}/db_{marker}"
    env = {
        **os.environ,
        "VIBESOAR_DATABASE_URL": url,
        "VIBESOAR_ENVIRONMENT": "local",
        "VIBESOAR_SECURITY_DB_ROLE_CHECK": "off",
        "PYTHONUNBUFFERED": "1",
    }
    process = subprocess.Popen(
        [sys.executable, "-P", "-m", "vibesoar_api.identity"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    time.sleep(RUN_SECONDS)
    process.send_signal(signal.SIGINT)
    try:
        output, _ = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
    lines = output.splitlines()
    assert lines, "the reconciler wrote nothing"
    for leak in (marker, "127.0.0.1", "Connection refused", "Traceback", 'File "'):
        assert [line for line in lines if leak in line] == [], leak
    parsed = [json.loads(line) for line in lines]
    assert all(isinstance(line, dict) and "logger" in line for line in parsed), lines
    failed = [line for line in parsed if line.get("event") == "identity.reconcile_pass_failed"]
    assert failed, lines
    for line in failed:
        assert line["logger"] == "vibesoar.identity"
        assert line["level"] == "error"
        assert line["error"] == "OperationalError"
        assert line["reason"] == "connection"
