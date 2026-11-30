"""scripts/dev_mfa.sh keeps the OTP form after the password form (found by the e2e run).

Updating a Keycloak execution with a partial body ({"id", "requirement"}) reset its
priority to 0: the OTP form moved before the password form and every login failed with
"Invalid username or password" before anything was typed. The script now sends the
whole execution with a priority above the password form. This runs the script's own
Python snippet on the representation Keycloak returns.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[4] / "scripts" / "dev_mfa.sh"
EXECUTIONS = [
    {
        "id": "otp",
        "requirement": "DISABLED",
        "providerId": "auth-otp-form",
        "authenticationConfig": "cfg-otp",
        "index": 0,
        "priority": 0,
    },
    {
        "id": "pwd",
        "requirement": "REQUIRED",
        "providerId": "auth-username-password-form",
        "authenticationConfig": "cfg-pwd",
        "index": 1,
        "priority": 10,
    },
]


def _snippet() -> str:
    match = re.search(r"python3 -c '\n(.*?)' \"\$requirement\"\)", SCRIPT.read_text(), re.S)
    assert match is not None, "the execution update snippet is missing"
    return match.group(1)


@pytest.mark.parametrize("requirement", ["REQUIRED", "DISABLED"])
def test_the_otp_form_stays_after_the_password_form(requirement: str) -> None:
    result = subprocess.run(  # noqa: S603 - the repository's own snippet, no shell
        [sys.executable, "-c", _snippet(), requirement],
        input=json.dumps(EXECUTIONS),
        capture_output=True,
        text=True,
        check=True,
    )
    body = json.loads(result.stdout)
    assert body["id"] == "otp"
    assert body["requirement"] == requirement
    assert body["priority"] > 10
    assert body["authenticationConfig"] == "cfg-otp"


def test_the_script_never_sends_a_partial_execution() -> None:
    assert '-b "{\\"id\\": \\"$execution\\"' not in SCRIPT.read_text()
