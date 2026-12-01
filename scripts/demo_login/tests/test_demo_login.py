"""AN-124: ``make demo-login`` prints the local demo users with their published passwords and
the TOTP code Keycloak expects right now, and never prints a value that is not a published
local-dev value.

The codes are checked against an RFC 6238 oracle written here, which is itself checked against
the RFC 4226 test vector, so the script and the oracle cannot share a mistake."""

import hashlib
import hmac
import json
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts/demo_login/demo_login.py"
REALM = REPO / "infra/keycloak/import/vibesoar-realm.json"
AT = 1_795_000_000.0
RFC4226_SECRET = b"12345678901234567890"
TOTP_SETTINGS = {"subType": "totp", "digits": 6, "period": 30, "algorithm": "HmacSHA1"}
RFC4226_CODES = ["755224", "287082", "359152", "969429", "338314"]


def oracle(secret: bytes, counter: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter with the script and fixed arguments
        [sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True, check=False
    )


def realm_users() -> list[dict[str, object]]:
    document = json.loads(REALM.read_text(encoding="utf-8"))
    users = document["users"]
    assert isinstance(users, list)
    return [u for u in users if isinstance(u, dict)]


def row_of(output: str, username: str) -> list[str]:
    line = next(line for line in output.splitlines() if line.split(" ", 1)[0] == username)
    return line.split()


def test_the_oracle_matches_rfc_4226() -> None:
    assert [oracle(RFC4226_SECRET, c) for c in range(5)] == RFC4226_CODES


def test_every_demo_user_is_listed_with_its_password_and_the_current_code() -> None:
    result = run("--at", str(AT))
    assert result.returncode == 0, result.stderr
    names = [str(u["username"]) for u in realm_users()]
    assert len(names) >= 20
    for name in names:
        password, code, left = row_of(result.stdout, name)[1:4]
        assert password == f"local-dev-only-{name}"
        expected = oracle(f"local-dev-only-totp-{name}".encode(), int(AT) // 30)
        assert code == expected
        assert left == str(30 - int(AT) % 30)


def test_roles_mark_the_default_role() -> None:
    result = run("--at", str(AT), "--only", "rkeller")
    assert result.returncode == 0
    assert "analyst_l2*" in result.stdout
    assert "soc-l2" in result.stdout


def test_only_filters_and_an_unknown_user_is_refused() -> None:
    result = run("--at", str(AT), "--only", "rkeller,msteiner")
    rows = result.stdout.splitlines()[1:]
    users = [line.split(" ", 1)[0] for line in rows if line and not line.startswith("Fictional")]
    assert users == ["rkeller", "msteiner"]
    refused = run("--only", "nobody")
    assert refused.returncode == 2
    assert "nobody" in refused.stderr


def test_a_value_that_is_not_published_is_never_printed(tmp_path: Path) -> None:
    own_login_value = "an-own-login-value-7f3a"
    own_seed = "an-own-totp-seed-91bc"
    user = {
        "username": "ownsecrets",
        "realmRoles": ["analyst_l1"],
        "groups": ["/soc-l1"],
        "attributes": {"clearance": ["internal"]},
        "credentials": [
            {"type": "password", "value": own_login_value},
            {
                "type": "otp",
                "secretData": json.dumps({"value": own_seed}),
                "credentialData": json.dumps(TOTP_SETTINGS),
            },
        ],
    }
    realm = tmp_path / "realm.json"
    realm.write_text(json.dumps({"users": [user]}), encoding="utf-8")
    result = run("--realm", str(realm), "--at", str(AT))
    assert result.returncode == 0
    assert own_login_value not in result.stdout + result.stderr
    assert own_seed not in result.stdout + result.stderr
    assert oracle(own_seed.encode(), int(AT) // 30) not in result.stdout
    assert result.stdout.count("(not a published demo value)") == 2
