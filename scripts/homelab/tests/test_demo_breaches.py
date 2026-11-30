"""make homelab-demo-breaches (AN-067): scripts/homelab/demo-breaches.sh in a copy of
scripts/homelab, with stand-ins for docker, make and certutil on PATH.

The reset tunnel is up while ``make demo-breaches`` runs and removed after it, on success
and on failure; the host tools get what ``make homelab-reset`` gives its operators (the CA,
the password and seed files by path, the stack's URLs, the database through the tunnel) and
``DEMO_CONTENT_PUSH`` as ``scripts/demo_reset.sh`` builds it. No password or seed is printed.
The tunnel's two ports are real listening sockets, so lib.sh's wait returns at once.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HOMELAB = ROOT / "scripts" / "homelab"
MAKEFILE = ROOT / "Makefile"
PASSWORD = "stand-in-password-value-7Q"  # noqa: S105 - a test value, not a secret
SEED = "STANDINSEEDVALUEJBSWY3DP"
DB_PASSWORD = "stand-in-db-password-K2"  # noqa: S105 - a test value, not a secret
BASE = "infra/docker-compose.yml"
OVERLAY = "infra/homelab/docker-compose.homelab.yml"
DENIED = "infra/homelab/docker-compose.homelab-egress-denied.yml"
CA = "infra/homelab/docker-compose.homelab-connector-ca.yml"

DOCKER = r"""#!/usr/bin/env bash
echo "$*" >>"$FAKE_CALLS"
case " $* " in
  *" up -d --no-deps reset-tunnel "*) touch "$FAKE_TUNNEL" ;;
  *" rm -sf reset-tunnel "*) rm -f "$FAKE_TUNNEL" ;;
  *" exec -T caddy cat "*)
    printf -- '-----BEGIN CERTIFICATE-----\nstand-in\n-----END CERTIFICATE-----\n' ;;
esac
exit 0
"""
"""The stand-in docker: every call logged; the tunnel's up and rm keep a marker file;
caddy's root certificate is a stand-in."""

MAKE = r"""#!/usr/bin/env bash
echo "make $*" >>"$FAKE_CALLS"
state=down
[ -e "$FAKE_TUNNEL" ] && state=up
echo "$state" >"$FAKE_RECORD/tunnel"
for name in VIBESOAR_DATABASE_URL DEMO_CONTENT_PUSH DEMO_COMPOSE_OVERLAY DEMO_ENV_FILE \
  DEMO_API_URL DEMO_MOCK_WORLD_URL E2E_WEB_URL E2E_API_URL KNOTS_DEMO_PASSWORDS_FILE \
  KNOTS_DEMO_TOTP_FILE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS COMPOSE_PROJECT_NAME HOME UV_CACHE_DIR; do
  printf '%s=%s\n' "$name" "${!name-}" >>"$FAKE_RECORD/env"
done
exit "${FAKE_MAKE_STATUS:-0}"
"""
"""The stand-in make: records its arguments, whether the tunnel is up, and the
environment it was given."""

ENV = """KNOTS_PUBLIC_URL=https://localhost
KNOTS_COMPOSE_PROJECT=knots-fake
KNOTS_HOSTNAME=localhost
KNOTS_AUTH_HOSTNAME=localhost
KNOTS_TLS=internal
KNOTS_RESET_PG_PORT={pg}
KNOTS_RESET_WORLD_PORT={world}
VIBESOAR_DATABASE_URL=postgresql://vibesoar:{password}@127.0.0.1:{pg}/vibesoar
"""


@dataclass
class Kit:
    root: Path
    record: Path
    calls: Path
    tunnel: Path
    env: dict[str, str]
    pg: int
    world: int

    def write_env(self, extra: str = "") -> None:
        text = ENV.format(pg=self.pg, world=self.world, password=DB_PASSWORD) + extra
        (self.root / "infra/homelab/.env.homelab").write_text(text)

    def run(self, **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv
            ["/bin/bash", str(self.root / "scripts/homelab/demo-breaches.sh")],
            capture_output=True,
            text=True,
            env={**self.env, **extra},
            check=False,
        )

    def log(self) -> list[str]:
        return self.calls.read_text().splitlines()

    def make_env(self) -> dict[str, str]:
        lines = (self.record / "env").read_text().splitlines()
        return dict(line.split("=", 1) for line in lines)


def _listener() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    return sock


@pytest.fixture
def kit(tmp_path: Path) -> Iterator[Kit]:
    root = tmp_path / "root"
    homelab = root / "scripts/homelab"
    homelab.mkdir(parents=True)
    for name in ("lib.sh", "ca.sh", "demo-breaches.sh"):
        shutil.copy2(HOMELAB / name, homelab / name)
    shutil.copy2(ROOT / "scripts/demo_reset.sh", root / "scripts/demo_reset.sh")
    secrets = root / "infra/homelab/secrets"
    secrets.mkdir(parents=True)
    (secrets / "demo-users.txt").write_text(f"rkeller {PASSWORD}\n")
    (secrets / "demo-totp.txt").write_text(f"rkeller {SEED}\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(DOCKER)
    (bin_dir / "make").write_text(MAKE)
    (bin_dir / "certutil").write_text(f'#!/bin/bash\necho "certutil $*" >> {tmp_path}/calls.log\n')
    for tool in ("docker", "make", "certutil"):
        (bin_dir / tool).chmod(0o755)
    record = tmp_path / "record"
    record.mkdir()
    calls = tmp_path / "calls.log"
    calls.touch()
    pg, world = _listener(), _listener()
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "FAKE_CALLS": str(calls),
        "FAKE_TUNNEL": str(tmp_path / "tunnel-up"),
        "FAKE_RECORD": str(record),
    }
    ports = (pg.getsockname()[1], world.getsockname()[1])
    found = Kit(root, record, calls, tmp_path / "tunnel-up", env, *ports)
    found.write_env()
    try:
        yield found
    finally:
        pg.close()
        world.close()


def _index(lines: list[str], needle: str) -> int:
    found = [i for i, line in enumerate(lines) if needle in line]
    assert found, needle
    return found[0]


def test_make_demo_breaches_runs_with_the_tunnel_up_and_it_is_removed_after(kit: Kit) -> None:
    done = kit.run()
    assert done.returncode == 0, done.stderr
    assert (kit.record / "tunnel").read_text().strip() == "up"
    assert not kit.tunnel.exists()
    log = kit.log()
    up = _index(log, "up -d --no-deps reset-tunnel")
    make = _index(log, "make --no-print-directory demo-breaches")
    down = _index(log, "rm -sf reset-tunnel")
    assert up < make < down
    assert "--profile reset" in log[up]
    assert "-p knots-fake" in log[up]
    assert "reset tunnel removed" in done.stdout


def test_a_failed_run_removes_the_tunnel_and_fails(kit: Kit) -> None:
    done = kit.run(FAKE_MAKE_STATUS="2")
    assert done.returncode == 2
    assert (kit.record / "tunnel").read_text().strip() == "up"
    assert not kit.tunnel.exists()
    log = kit.log()
    assert _index(log, "make --no-print-directory demo-breaches") < _index(
        log, "rm -sf reset-tunnel"
    )


def test_the_host_tools_get_the_operators_environment(kit: Kit) -> None:
    """No wrap for HOME: the NSS database is in ``$HOME``, where Chromium trusts Caddy's
    root certificate (``$HOME/.pki/nssdb``)."""
    done = kit.run()
    assert done.returncode == 0, done.stderr
    env = kit.make_env()
    root = kit.root.resolve()
    assert env["VIBESOAR_DATABASE_URL"].endswith(f"@127.0.0.1:{kit.pg}/vibesoar")
    assert env["DEMO_MOCK_WORLD_URL"] == f"http://127.0.0.1:{kit.world}"
    assert env["DEMO_API_URL"] == env["E2E_WEB_URL"] == env["E2E_API_URL"] == "https://localhost"
    assert env["DEMO_ENV_FILE"] == "infra/homelab/.env.homelab"
    assert env["COMPOSE_PROJECT_NAME"] == "knots-fake"
    assert env["KNOTS_DEMO_PASSWORDS_FILE"] == str(root / "infra/homelab/secrets/demo-users.txt")
    assert env["KNOTS_DEMO_TOTP_FILE"] == str(root / "infra/homelab/secrets/demo-totp.txt")
    ca = str(root / "infra/homelab/knots-homelab-ca.crt")
    assert env["CURL_CA_BUNDLE"] == env["NODE_EXTRA_CA_CERTS"] == ca
    assert env["HOME"] == kit.env["HOME"]
    assert any(line.startswith("certutil ") and " -A " in line for line in kit.log())
    output = done.stdout + done.stderr
    for value in (PASSWORD, SEED, DB_PASSWORD):
        assert value not in output


def test_each_overlay_is_its_own_file_in_the_content_push(kit: Kit) -> None:
    kit.write_env(
        "KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS=10.213.77.0/28\n"
        "KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem\n"
    )
    done = kit.run()
    assert done.returncode == 0, done.stderr
    env = kit.make_env()
    assert env["DEMO_COMPOSE_OVERLAY"] == f"{OVERLAY}:{DENIED}:{CA}"
    assert env["DEMO_CONTENT_PUSH"].split() == [
        "docker",
        "compose",
        "-f",
        BASE,
        "-f",
        OVERLAY,
        "-f",
        DENIED,
        "-f",
        CA,
        "--env-file",
        "infra/homelab/.env.homelab",
        "--profile",
        "full",
        "run",
        "--rm",
        "-T",
        "-e",
        "KNOTS_CONTENT_FETCH",
        "content-repo",
    ]


@pytest.mark.parametrize("extra", ["", "KNOTS_CONNECTOR_HOST=cti.example=198.51.100.20\n"])
def test_lib_builds_the_content_push_demo_reset_builds(kit: Kit, extra: str) -> None:
    """lib.sh's ``DEMO_CONTENT_PUSH`` equals the one scripts/demo_reset.sh exports for the
    same environment (its play step with a stand-in command; nothing else runs)."""
    kit.write_env(extra)
    bin_dir = Path(kit.env["PATH"].split(":", 1)[0])
    (bin_dir / "uv").write_text("#!/bin/bash\nexit 0\n")
    (bin_dir / "uv").chmod(0o755)
    python = bin_dir / "fake-python"
    python.write_text("#!/bin/bash\necho 127.0.0.1 vibesoar vibesoar\n")
    python.chmod(0o755)
    play = bin_dir / "play"
    play.write_text(f'#!/bin/bash\nprintf "%s" "$DEMO_CONTENT_PUSH" > {kit.record}/demo-reset\n')
    play.chmod(0o755)
    script = (
        f". {kit.root}/scripts/homelab/lib.sh; load_env; export_reset_env; "
        f'printf "%s" "$DEMO_CONTENT_PUSH" > {kit.record}/lib; '
        "unset DEMO_CONTENT_PUSH; "
        f"DEMO_PYTHON={python} PLAY_COMMAND={play} DEMO_SETTLE_SECONDS=0 "
        "scripts/demo_reset.sh --only play"
    )
    done = subprocess.run(  # noqa: S603 - bash with a fixed script
        ["/bin/bash", "-c", script], env=kit.env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    from_lib = (kit.record / "lib").read_text()
    assert from_lib == (kit.record / "demo-reset").read_text()
    assert from_lib.count(" -f ") == 2 + extra.count("KNOTS_CONNECTOR_HOST")


@pytest.mark.parametrize("missing", ["demo-users.txt", "demo-totp.txt"])
def test_a_missing_file_stops_it_before_the_tunnel(kit: Kit, missing: str) -> None:
    (kit.root / "infra/homelab/secrets" / missing).unlink()
    done = kit.run()
    assert done.returncode != 0
    assert f"{missing} is missing: make homelab-init" in done.stderr
    assert not any("reset-tunnel" in line for line in kit.log())
    assert not (kit.record / "env").exists()


def test_a_name_that_does_not_resolve_stops_it_before_the_tunnel(kit: Kit) -> None:
    kit.write_env("KNOTS_AUTH_HOSTNAME=knots-auth.invalid\n")
    done = kit.run()
    assert done.returncode != 0
    assert "knots-auth.invalid does not resolve" in done.stderr
    assert not any("reset-tunnel" in line for line in kit.log())


def test_another_nss_home_wraps_make_and_keeps_uvs_cache(kit: Kit, tmp_path: Path) -> None:
    pki = tmp_path / "pki"
    pki.mkdir()
    done = kit.run(KNOTS_PKI_HOME=str(pki))
    assert done.returncode == 0, done.stderr
    env = kit.make_env()
    assert env["HOME"] == str(pki)
    assert env["UV_CACHE_DIR"] == f"{kit.env['HOME']}/.cache/uv"
    assert any(f"-d sql:{pki}/.pki/nssdb" in line for line in kit.log())


def test_the_target_calls_the_script_with_make() -> None:
    text = MAKEFILE.read_text()
    start = text.index("homelab-demo-breaches: ##")
    recipe = text[start:].splitlines()[1]
    assert recipe == '\t$(HOMELAB) MAKE="$(MAKE)" scripts/homelab/demo-breaches.sh'
    assert "tests/test_demo_breaches.py" in text[text.index("homelab-test: ##") :]
    phony = text[text.index(".PHONY: homelab-init") :].split("\nhomelab-init:")[0]
    assert "homelab-demo-breaches" in phony


def test_the_script_is_executable_bash() -> None:
    path = HOMELAB / "demo-breaches.sh"
    assert path.stat().st_mode & 0o100
    subprocess.run(["bash", "-n", str(path)], check=True)  # noqa: S603, S607 - fixed argv


def test_reset_checks_the_operators_files_before_the_tunnel() -> None:
    text = (HOMELAB / "reset.sh").read_text()
    assert text.index("operator_env") < text.index("reset_tunnel_up")
    assert text.index("reset_tunnel_up") < text.index('scripts/demo_reset.sh "$@"')
