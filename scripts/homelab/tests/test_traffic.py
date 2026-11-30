"""make homelab-traffic (AN-053): scripts/homelab/traffic.sh with a stand-in for Playwright.

The script passes the homelab's passwords and one-time code seeds by their paths only, the
stack's URL, and the number of rounds; it refuses a wrong ROUNDS before anything runs. No
value of the files is printed. The round itself is e2e/operators/traffic.op.ts.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCRIPT = ROOT / "scripts" / "homelab" / "traffic.sh"
PASSWORD = "stand-in-password-value-7Q"  # noqa: S105 - a test value, not a secret
SEED = "STANDINSEEDVALUEJBSWY3DP"


def _files(tmp_path: Path, tls: str) -> dict[str, str]:
    """The homelab files and a Playwright stand-in that prints the names it was given and
    the values that are not secret."""
    env = tmp_path / ".env.homelab"
    env.write_text(
        "KNOTS_PUBLIC_URL=https://localhost\nKNOTS_COMPOSE_PROJECT=knots-homelab\n"
        f"KNOTS_HOSTNAME=localhost\nKNOTS_AUTH_HOSTNAME=localhost\nKNOTS_TLS='{tls}'\n"
    )
    users = tmp_path / "demo-users.txt"
    users.write_text(f"rkeller {PASSWORD}\n")
    seeds = tmp_path / "demo-totp.txt"
    seeds.write_text(f"rkeller {SEED}\n")
    record = tmp_path / "record"
    stub = tmp_path / "playwright-stand-in"
    stub.write_text(
        "#!/bin/bash\n"
        f'printf "%s\\n" "$@" > {record}.argv\n'
        f"env | cut -d= -f1 | sort > {record}.names\n"
        'echo "rounds=$TRAFFIC_ROUNDS web=$E2E_WEB_URL api=$E2E_API_URL"\n'
        'echo "users=$KNOTS_DEMO_PASSWORDS_FILE seeds=$KNOTS_DEMO_TOTP_FILE"\n'
        'echo "ca=${NODE_EXTRA_CA_CERTS:-none}"\n'
    )
    stub.chmod(0o755)
    return {
        "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "KNOTS_ENV_FILE": str(env),
        "KNOTS_USERS_FILE": str(users),
        "KNOTS_TOTP_FILE": str(seeds),
        "TRAFFIC_COMMAND": str(stub),
    }


def _run(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - bash with the fixed script
        ["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False
    )


OWN_TLS = "/etc/caddy/certs/knots.pem /etc/caddy/certs/knots.key"


def test_one_round_by_default_with_the_files_by_path_only(tmp_path: Path) -> None:
    """With the bank's own certificate there is nothing to trust: no CA is passed."""
    env = _files(tmp_path, OWN_TLS)
    done = _run(env)
    assert done.returncode == 0, done.stderr
    assert "rounds=1 web=https://localhost api=https://localhost" in done.stdout
    assert f"users={env['KNOTS_USERS_FILE']} seeds={env['KNOTS_TOTP_FILE']}" in done.stdout
    assert "ca=none" in done.stdout
    assert PASSWORD not in done.stdout + done.stderr
    assert SEED not in done.stdout + done.stderr
    names = (tmp_path / "record.names").read_text().split()
    assert "KNOTS_DEMO_PASSWORDS_FILE" in names
    assert "KNOTS_DEMO_TOTP_FILE" in names


def test_rounds_are_passed_on(tmp_path: Path) -> None:
    env = _files(tmp_path, OWN_TLS)
    done = _run({**env, "ROUNDS": "12"})
    assert done.returncode == 0, done.stderr
    assert "rounds=12 " in done.stdout


@pytest.mark.parametrize("rounds", ["0", "51", "-1", "2.5", "two", "1;id"])
def test_a_wrong_number_of_rounds_is_refused_before_anything_runs(
    tmp_path: Path, rounds: str
) -> None:
    env = _files(tmp_path, OWN_TLS)
    done = _run({**env, "ROUNDS": rounds})
    assert done.returncode != 0
    assert "ROUNDS must be a whole number from 1 to 50" in done.stderr
    assert not (tmp_path / "record.argv").exists()


def test_missing_files_are_named_without_their_contents(tmp_path: Path) -> None:
    env = _files(tmp_path, OWN_TLS)
    done = _run({**env, "KNOTS_TOTP_FILE": str(tmp_path / "none.txt")})
    assert done.returncode != 0
    assert "one-time code seeds file is missing" in done.stderr
    assert not (tmp_path / "record.argv").exists()


def test_internal_tls_trusts_the_kept_certificate_without_the_stack(tmp_path: Path) -> None:
    """No docker at all: the kept copy is used, the running stack is not asked."""
    env = _files(tmp_path, "internal")
    ca = tmp_path / "knots-homelab-ca.crt"
    ca.write_text("-----BEGIN CERTIFICATE-----\nstand-in\n-----END CERTIFICATE-----\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text("#!/bin/bash\necho docker-called >&2\nexit 1\n")
    (bin_dir / "certutil").write_text(f'#!/bin/bash\necho "$@" >> {tmp_path}/certutil.log\n')
    for tool in ("docker", "certutil"):
        (bin_dir / tool).chmod(0o755)
    done = _run({**env, "KNOTS_CA_FILE": str(ca)})
    assert done.returncode == 0, done.stderr
    assert "docker-called" not in done.stderr
    assert f"ca={ca}" in done.stdout
    assert "-A" in (tmp_path / "certutil.log").read_text()
