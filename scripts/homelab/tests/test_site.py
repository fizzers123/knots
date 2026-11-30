"""OS-002: one untracked site file holds every private value.

``infra/site/site.env`` (git-ignored, 0600) holds the owner's own values; the committed
``infra/site/site.env.example`` documents every key with placeholders. These tests check
the reader (``site_file.py``), the example, the homelab targets that read a site value,
and, with the owner's site file in place, that no tracked file holds one of its values.
They never print a value of the owner's file: a finding names the key, the file and the
line only.

``site_file`` is scripts/homelab's, on the path through conftest.py (mypy: MYPYPATH).
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import site_file

HERE = Path(__file__).resolve().parent
HOMELAB = HERE.parent
ROOT = HERE.parents[2]
SITE_DIR = ROOT / "infra" / "site"
EXAMPLE = SITE_DIR / "site.env.example"
OWNER_FILE = SITE_DIR / "site.env"

DOCUMENTATION_NETWORKS = tuple(
    ipaddress.IPv4Network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")
DNS_NAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
REPOSITORY_NAME = "knots.git"
EXAMPLE_PROXY = "192.0.2.49"


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - git with fixed arguments and the value as one argv item
        ["git", *args],  # noqa: S607 - git from PATH, as the other homelab tests use it
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def private_copy(source: Path, target: Path) -> Path:
    shutil.copyfile(source, target)
    target.chmod(0o600)
    return target


def write_private(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def make_dry_run(*args: str) -> subprocess.CompletedProcess[str]:
    environ = {key: value for key, value in os.environ.items() if key != "SMOKE_VIA"}
    return subprocess.run(  # noqa: S603 - make with fixed arguments
        ["make", "--no-print-directory", "-n", *args],  # noqa: S607 - make from PATH
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=environ,
    )


def smoke_via(output: str) -> str:
    match = re.search(r"SMOKE_VIA=(\S*) pnpm --filter @vibesoar/e2e exec node", output)
    assert match, "make -n homelab-smoke prints no SMOKE_VIA for the smoke"
    return match.group(1)


def test_every_site_key_a_tracked_file_names_is_in_the_example() -> None:
    named = set(git("grep", "-ohIP", r"KNOTS_SITE_[A-Z0-9_]++(?!\*)").stdout.split())
    documented = set(site_file.load_example())
    assert named, "no tracked file names a site key"
    assert sorted(named - documented) == []


def test_the_example_holds_placeholders_only() -> None:
    values = site_file.load_example()
    assert values, "the example documents no key"
    assert values[site_file.PUBLIC_KEYS] == "", "the example makes no value public"
    for key, raw in values.items():
        if key == site_file.PUBLIC_KEYS:
            continue
        assert raw, f"{key}: the example shows a placeholder for every key"
        for token in re.split(r"[,@:/]", raw):
            if IPV4.fullmatch(token):
                network = ipaddress.IPv4Network(token, strict=False)
                assert any(network.subnet_of(doc) for doc in DOCUMENTATION_NETWORKS), key
            elif DNS_NAME.fullmatch(token) and token != REPOSITORY_NAME:
                assert token.endswith(".example"), key


def test_the_site_file_and_the_deny_list_are_never_tracked() -> None:
    for name in ("site.env", "private-words.txt"):
        assert git("check-ignore", "-q", f"infra/site/{name}").returncode == 0, name
    assert git("ls-files", "--error-unmatch", "infra/site/site.env").returncode != 0


def test_a_line_that_is_no_setting_is_refused_by_its_number(tmp_path: Path) -> None:
    for text in ("KNOTS_SITE_PROXY 192.0.2.1\n", "OTHER_KEY=x\n", "knots_site_proxy=x\n"):
        with pytest.raises(site_file.SiteError, match=r":1: not a KNOTS_SITE_<NAME>=<value> line"):
            site_file.parse(text, tmp_path / "site.env")


@pytest.mark.parametrize(
    "value", ["'192.0.2.1'", '"x"', "a b", "$(id)", "`id`", "a;b", "a$HOME", "a\\b"]
)
def test_a_value_a_shell_could_misread_is_refused_without_showing_it(
    tmp_path: Path, value: str
) -> None:
    with pytest.raises(site_file.SiteError) as refused:
        site_file.parse(f"# a note\n\nKNOTS_SITE_PROXY={value}\n", tmp_path / "site.env")
    assert ":3: KNOTS_SITE_PROXY has a character outside" in str(refused.value)
    assert value not in str(refused.value)


def test_a_key_set_twice_is_refused(tmp_path: Path) -> None:
    with pytest.raises(site_file.SiteError, match=r":2: KNOTS_SITE_PROXY is set twice"):
        site_file.parse("KNOTS_SITE_PROXY=192.0.2.1\nKNOTS_SITE_PROXY=\n", tmp_path / "s.env")


def test_an_empty_value_is_none_and_a_missing_key_is_named(tmp_path: Path) -> None:
    path = write_private(tmp_path / "site.env", "KNOTS_SITE_PROXY=\n")
    values = site_file.load(path)
    assert site_file.value(values, "KNOTS_SITE_PROXY", path) == ""
    with pytest.raises(site_file.SiteError, match="has no KNOTS_SITE_DOMAIN: add it as in"):
        site_file.value(values, "KNOTS_SITE_DOMAIN", path)
    assert "KNOTS_SITE_DOMAIN" in site_file.missing_keys(values, site_file.load_example())


def test_a_site_file_others_can_read_is_refused(tmp_path: Path) -> None:
    path = private_copy(EXAMPLE, tmp_path / "site.env")
    for mode in (0o640, 0o604, 0o644):
        path.chmod(mode)
        with pytest.raises(site_file.SiteError, match="readable by others: chmod 600"):
            site_file.load(path)
    path.chmod(0o600)
    assert site_file.load(path) == site_file.load_example()


def test_a_missing_site_file_says_how_to_make_one(tmp_path: Path) -> None:
    with pytest.raises(
        site_file.SiteError, match=r"is missing: copy infra/site/site\.env\.example"
    ):
        site_file.load(tmp_path / "site.env")


def test_messages_name_paths_inside_the_repository_relatively() -> None:
    assert site_file.shown(EXAMPLE) == "infra/site/site.env.example"
    assert site_file.shown(Path("/elsewhere/owner/site.env")) == "site.env"


def test_private_values_split_the_lists_and_skip_empty_ones() -> None:
    values = {
        "KNOTS_SITE_LOCAL_USERS": "dev-user,,other-user",
        "KNOTS_SITE_PROXY": "",
        "KNOTS_SITE_DOMAIN": "site.example",
    }
    assert site_file.private_values(values) == {
        "KNOTS_SITE_LOCAL_USERS": ["dev-user", "other-user"],
        "KNOTS_SITE_DOMAIN": ["site.example"],
    }
    assert set(site_file.load_example()) >= site_file.LIST_KEYS


def test_private_values_leave_out_exactly_the_keys_made_public() -> None:
    values = {
        "KNOTS_SITE_GIT_USER": "owner-login",
        "KNOTS_SITE_GIT_HOST": "git.site.example",
        "KNOTS_SITE_LOCAL_USERS": "dev-user",
        "KNOTS_SITE_PUBLIC_KEYS": "KNOTS_SITE_GIT_USER",
    }
    assert site_file.public_keys(values) == {"KNOTS_SITE_GIT_USER"}
    assert site_file.private_values(values) == {
        "KNOTS_SITE_GIT_HOST": ["git.site.example"],
        "KNOTS_SITE_LOCAL_USERS": ["dev-user"],
    }
    assert site_file.public_keys({"KNOTS_SITE_PUBLIC_KEYS": ""}) == frozenset()


@pytest.mark.parametrize(
    ("listed", "refusal"),
    [
        ("KNOTS_SITE_GIT_HOST", "names KNOTS_SITE_GIT_HOST, which the file does not hold"),
        ("KNOTS_SITE_PUBLIC_KEYS", "names itself"),
        ("KNOTS_SITE_GIT_USER,owner-login", "item 2 is not a KNOTS_SITE_<NAME> key"),
    ],
)
def test_a_public_key_the_file_lacks_or_the_list_itself_is_refused(
    listed: str, refusal: str
) -> None:
    values = {"KNOTS_SITE_GIT_USER": "owner-login", "KNOTS_SITE_PUBLIC_KEYS": listed}
    with pytest.raises(site_file.SiteError, match=re.escape(refusal)) as refused:
        site_file.private_values(values)
    assert "owner-login" not in str(refused.value)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter and the script under test
        [sys.executable, "-I", str(HOMELAB / "site_file.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_command_line_prints_a_value_or_names_the_key(tmp_path: Path) -> None:
    path = private_copy(EXAMPLE, tmp_path / "site.env")
    done = run_cli("--file", str(path), "get", "KNOTS_SITE_PROXY")
    assert (done.returncode, done.stdout) == (0, f"{EXAMPLE_PROXY}\n")
    assert run_cli("--file", str(path), "check").returncode == 0
    write_private(path, "KNOTS_SITE_PROXY=192.0.2.49\n")
    lacking = run_cli("--file", str(path), "get", "KNOTS_SITE_DOMAIN")
    assert lacking.returncode == site_file.EXIT_REFUSED
    assert "has no KNOTS_SITE_DOMAIN" in lacking.stderr
    assert lacking.stdout == ""
    check = run_cli("--file", str(path), "check")
    assert check.returncode == site_file.EXIT_REFUSED
    assert "has no KNOTS_SITE_DOMAIN" in check.stderr
    assert EXAMPLE_PROXY not in check.stderr + check.stdout


def test_without_a_site_file_an_optional_value_is_empty(tmp_path: Path) -> None:
    absent = str(tmp_path / "site.env")
    optional = run_cli("--file", absent, "get", "--optional", "KNOTS_SITE_PROXY")
    assert (optional.returncode, optional.stdout) == (0, "\n")
    required = run_cli("--file", absent, "get", "KNOTS_SITE_PROXY")
    assert required.returncode == site_file.EXIT_REFUSED
    assert "is missing" in required.stderr
    assert run_cli("--file", absent, "get", "--optional", "OTHER").returncode != 0


def test_homelab_smoke_takes_the_proxy_from_the_site_file(tmp_path: Path) -> None:
    site = private_copy(EXAMPLE, tmp_path / "site.env")
    assert smoke_via(make_dry_run("homelab-smoke", f"SITE_ENV={site}").stdout) == EXAMPLE_PROXY


def test_an_explicit_smoke_via_wins_an_empty_one_too(tmp_path: Path) -> None:
    site = private_copy(EXAMPLE, tmp_path / "site.env")
    explicit = make_dry_run("homelab-smoke", f"SITE_ENV={site}", "SMOKE_VIA=198.51.100.7:8443")
    assert smoke_via(explicit.stdout) == "198.51.100.7:8443"
    direct = make_dry_run("homelab-smoke", f"SITE_ENV={site}", "SMOKE_VIA=")
    assert smoke_via(direct.stdout) == ""


def test_without_a_site_file_the_smoke_goes_to_caddy_directly(tmp_path: Path) -> None:
    done = make_dry_run("homelab-smoke", f"SITE_ENV={tmp_path / 'site.env'}")
    assert done.returncode == 0
    assert smoke_via(done.stdout) == ""


def test_a_site_file_without_the_key_stops_the_smoke_by_its_name(tmp_path: Path) -> None:
    site = write_private(tmp_path / "site.env", "KNOTS_SITE_DOMAIN=site.example\n")
    done = make_dry_run("homelab-smoke", f"SITE_ENV={site}")
    assert done.returncode != 0
    assert "has no KNOTS_SITE_PROXY" in done.stderr
    assert "KNOTS_SITE_PROXY refused" in done.stderr
    assert "pnpm" not in done.stdout


def test_a_broken_site_file_leaves_the_other_homelab_targets_alone(tmp_path: Path) -> None:
    site = write_private(tmp_path / "site.env", "not a setting\n")
    for target in ("homelab-status", "homelab-reset", "homelab-backup", "homelab-init"):
        assert make_dry_run(target, f"SITE_ENV={site}").returncode == 0, target


def test_demo_ready_smokes_directly_unless_told_otherwise() -> None:
    text = (HOMELAB / "demo-ready.sh").read_text()
    assert 'homelab-smoke HOMELAB_ENV="${HOMELAB_ENV:-infra/homelab/.env.homelab}" \\\n' in text
    assert '  SMOKE_VIA="${SMOKE_VIA:-}" ||' in text


owner_file_only = pytest.mark.skipif(
    not OWNER_FILE.exists(), reason="no infra/site/site.env: a checkout without private values"
)


@owner_file_only
def test_the_owner_file_is_private_and_complete() -> None:
    values = site_file.load(OWNER_FILE)
    assert site_file.missing_keys(values, site_file.load_example()) == []
    assert stat.S_IMODE(OWNER_FILE.stat().st_mode) & site_file.OTHERS_MAY_READ == 0


def _locations(grep: subprocess.CompletedProcess[str]) -> list[str]:
    assert grep.returncode in (0, 1), "git grep failed"
    return [":".join(line.split(":", 2)[:2]) for line in grep.stdout.splitlines()]


@owner_file_only
def test_no_tracked_file_holds_a_value_of_the_owner_file() -> None:
    findings: list[str] = []
    for key, items in site_file.private_values(site_file.load(OWNER_FILE)).items():
        for item in items:
            grep = git("grep", "-nIwF", "-e", item, "--", ".", ":!infra/site/site.env.example")
            findings += [f"{key} in {where}" for where in _locations(grep)]
    assert findings == []


@owner_file_only
def test_no_tracked_file_holds_an_address_of_the_owner_lan() -> None:
    raw = site_file.value(site_file.load(OWNER_FILE), "KNOTS_SITE_LAN_RANGE", OWNER_FILE)
    if not raw:
        pytest.skip("the owner's site file names no LAN range")
    lan = ipaddress.ip_network(raw)
    leading = str(lan.network_address).split(".")[: max(1, lan.prefixlen // 8)]
    pattern = r"\b" + r"\.".join(leading) + r"\.[0-9.]+"
    grep = git("grep", "-nIoP", "-e", pattern, "--", ".", ":!infra/site/site.env.example")
    assert grep.returncode in (0, 1), "git grep failed"
    findings: list[str] = []
    for line in grep.stdout.splitlines():
        where, _, literal = line.rpartition(":")
        address = literal.rstrip(".")
        if IPV4.fullmatch(address) and ipaddress.ip_address(address) in lan:
            findings.append(f"KNOTS_SITE_LAN_RANGE in {where}")
    assert findings == []


@owner_file_only
def test_the_smoke_takes_the_owner_proxy() -> None:
    proxy = site_file.value(site_file.load(OWNER_FILE), "KNOTS_SITE_PROXY", OWNER_FILE)
    passes_it = smoke_via(make_dry_run("homelab-smoke").stdout) == proxy
    assert passes_it, "make -n homelab-smoke does not pass the site file's KNOTS_SITE_PROXY"
