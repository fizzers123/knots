"""AN-052: a scenario child process trusts exactly the connector CA bundle its parent checked.

The three spawn sites (connector scenarios, flow scenarios, notebook scenarios) run for real:
only the child's program is swapped for a probe, which keeps the environment, the private
working directory and the stdin job the spawn site gives it. The probe confines itself with
the child's own Landlock policy, reads the CA setting it was given and opens a TLS connection
to a server whose CA is only in the configured file (certifi does not know it). It writes
its findings as the child's result, which the spawn site reads back as it would a real one.
"""

import asyncio
import datetime
import hashlib
import json
import ssl
import sys
import textwrap
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from knots.sandbox import landlock_abi
from pydantic import SecretStr

from vibesoar_connector_sdk.ca_bundle import (
    CA_FILE_ENV,
    CHILD_CA_NAME,
    configure_connector_ca,
    reset_connector_ca,
)
from vibesoar_contracts.connector_content import ConnectorScenarioCheck
from vibesoar_contracts.flows import FlowStage
from vibesoar_worker.connectors import scenarios as connector_scenarios
from vibesoar_worker.flows import scenarios as flow_scenarios
from vibesoar_worker.flows.confine import MIN_CHILD_ABI
from vibesoar_worker.notebooks import jobs as notebook_jobs

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or landlock_abi() < MIN_CHILD_ABI,
    reason="needs Landlock ABI 4 (the children's TCP rules)",
)

NOW = datetime.datetime.now(datetime.UTC)
DAY = datetime.timedelta(days=1)
SHA = "0" * 64
COMMIT = "0" * 40
SCRATCH = "postgresql://run@127.0.0.1:5432/scratch"
"""A scratch database URL for the flow children's policy; the probe never connects to it."""

PROBE = textwrap.dedent(
    """
    import json, os, socket, sys
    from pathlib import Path

    kind = sys.argv[1]
    job = json.loads(sys.stdin.buffer.read())
    private = Path.cwd()
    if kind == "connector":
        from vibesoar_worker.connectors.scenarios import ScenarioResult, child_policy
        from vibesoar_worker.flows.confine import confine_child
        policy = child_policy(private, os.environ)
    else:
        from vibesoar_worker.flows.confine import child_policy, confine_child
        from vibesoar_worker.flows.scenarios import ScenarioResult
        repository = Path(job["repository"]) if kind == "flow" else private
        policy = child_policy(
            database_url=job["databaseUrl"], repository=repository, private=private,
            env=os.environ,
        )
    found = {"confined": confine_child(policy)}
    if found["confined"] is None:
        from vibesoar_connector_sdk.ca_bundle import connector_ca
        from vibesoar_connector_sdk.http import connector_ssl_context

        setting = os.environ.get("VIBESOAR_CONNECTOR_CA_FILE")
        found["inside"] = setting is not None and Path(setting).parent == private
        bundle = connector_ca()
        found["fingerprints"] = [] if bundle is None else list(bundle.fingerprints)
        port = int(os.environ["VIBESOAR_MOCK_WORLD_URL"].rsplit(":", 1)[1])
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with connector_ssl_context().wrap_socket(raw, server_hostname="localhost"):
                    found["handshake"] = "trusted"
        except OSError as error:
            found["handshake"] = type(error).__name__
    result = ScenarioResult(status="error", error_summary=json.dumps(found, separators=(",", ":")))
    Path(job["resultPath"]).write_text(result.model_dump_json(), encoding="utf-8")
    """
)


@dataclass(frozen=True)
class Issued:
    certificate: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def fingerprint(self) -> str:
        der = self.certificate.public_bytes(serialization.Encoding.DER)
        return f"sha256:{hashlib.sha256(der).hexdigest()}"


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def make_ca(common: str) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name(common))
        .issuer_name(_name(common))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + 30 * DAY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return Issued(certificate, key)


def make_server(issuer: Issued) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name("localhost"))
        .issuer_name(issuer.certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + 30 * DAY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
        .sign(issuer.key, hashes.SHA256())
    )
    return Issued(certificate, key)


@asynccontextmanager
async def tls_server(tmp_path: Path, leaf: Issued) -> AsyncIterator[int]:
    cert = tmp_path / "server.pem"
    key = tmp_path / "server.key"
    cert.write_bytes(leaf.pem)
    key.write_bytes(
        leaf.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=context)
    async with server:
        yield int(server.sockets[0].getsockname()[1])


@pytest.fixture(scope="module")
def internal_ca() -> Issued:
    return make_ca("Example Privatbank Internal CA (test)")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(CA_FILE_ENV, raising=False)
    reset_connector_ca()
    yield
    reset_connector_ca()


Spawn = Callable[[], Awaitable[str | None]]


def spawn_sites(tmp_path: Path) -> dict[str, Spawn]:
    async def connector() -> str | None:
        job = connector_scenarios.CheckJob(
            connector_id="taxii-cti",
            compiled="{}",
            compiled_sha256=SHA,
            check=ConnectorScenarioCheck.READ_PURITY,
        )
        return (await connector_scenarios.run_in_child(job, 60.0)).error_summary

    async def flow() -> str | None:
        job = flow_scenarios.ChildJob(
            database_url=SecretStr(SCRATCH),
            repository=str(tmp_path),
            commit_sha=COMMIT,
            scenario_id="probe",
            scenario_sha256=SHA,
            result_path="-",
        )
        return (await flow_scenarios.run_in_child(job, 60.0)).error_summary

    async def notebook() -> str | None:
        job = notebook_jobs.ScenarioChildJob(
            database_url=SecretStr(SCRATCH),
            flow_id="probe",
            version=1,
            commit_sha=COMMIT,
            stage=FlowStage.NORMALISE,
            name="probe",
            notebook="",
            test="",
            scenario_id="probe",
            scenario_sha256=SHA,
            scenario_files={},
            result_path="-",
        )
        return (await notebook_jobs.run_scenario_child(job, 60.0)).error_summary

    return {"connector": connector, "flow": flow, "notebook": notebook}


@pytest.fixture
def children(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Swaps the children's program for the probe; collects each child's environment."""
    real = asyncio.create_subprocess_exec
    seen: list[dict[str, str]] = []

    async def probe_exec(
        program: str,
        *args: str,
        stdin: int,
        stdout: int,
        stderr: int,
        cwd: str,
        env: dict[str, str],
        start_new_session: bool,
    ) -> asyncio.subprocess.Process:
        assert args[:2] == ("-I", "-m")
        kind = {
            "vibesoar_worker.connectors.scenarios": "connector",
            "vibesoar_worker.flows.scenarios": "flow",
            "vibesoar_worker.notebooks": "notebook",
        }[args[2]]
        seen.append(env)
        with (tmp_path / f"{kind}.stderr").open("ab") as log:
            return await real(
                program,
                "-I",
                "-c",
                PROBE,
                kind,
                stdin=stdin,
                stdout=stdout,
                stderr=log,
                cwd=cwd,
                env=env,
                start_new_session=start_new_session,
            )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", probe_exec)
    return seen


def findings(summary: str | None, tmp_path: Path, kind: str) -> dict[str, object]:
    stderr = tmp_path / f"{kind}.stderr"
    assert summary is not None, stderr.read_text(errors="replace")[-2000:]
    assert summary.startswith("{"), (summary, stderr.read_text(errors="replace")[-2000:])
    found: dict[str, object] = json.loads(summary)
    return found


@pytest.mark.parametrize("kind", ["connector", "flow", "notebook"])
async def test_a_scenario_child_trusts_the_ca_only_the_configured_file_contains(
    kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    internal_ca: Issued,
    children: list[dict[str, str]],
) -> None:
    """The CA is configured as the settings do at start, from ``.env``: never in this
    process's environment. The child names a copy in its private directory, never the
    parent's mount."""
    ca_file = tmp_path / "mount" / "connector-ca.pem"
    ca_file.parent.mkdir()
    ca_file.write_bytes(b"# The bank's internal CA (test)\n" + internal_ca.pem)
    configure_connector_ca(ca_file)
    async with tls_server(tmp_path, make_server(internal_ca)) as port:
        monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
        monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", f"http://127.0.0.1:{port}")
        summary = await spawn_sites(tmp_path)[kind]()
    found = findings(summary, tmp_path, kind)
    assert found == {
        "confined": None,
        "inside": True,
        "fingerprints": [internal_ca.fingerprint],
        "handshake": "trusted",
    }
    [env] = children
    assert env[CA_FILE_ENV].endswith(f"/{CHILD_CA_NAME}")
    assert str(ca_file.parent) not in json.dumps(env)


@pytest.mark.parametrize("kind", ["connector", "flow", "notebook"])
async def test_without_a_configured_ca_the_child_refuses_the_same_server(
    kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    internal_ca: Issued,
    children: list[dict[str, str]],
) -> None:
    """The control: certifi alone does not know the internal CA, and a CA variable in the
    parent's environment that the parent never configured is not handed down."""
    configure_connector_ca(None)
    ca_file = tmp_path / "connector-ca.pem"
    ca_file.write_bytes(internal_ca.pem)
    monkeypatch.setenv(CA_FILE_ENV, str(ca_file))
    async with tls_server(tmp_path, make_server(internal_ca)) as port:
        monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
        monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", f"http://127.0.0.1:{port}")
        summary = await spawn_sites(tmp_path)[kind]()
    found = findings(summary, tmp_path, kind)
    assert found == {
        "confined": None,
        "inside": False,
        "fingerprints": [],
        "handshake": "SSLCertVerificationError",
    }
    [env] = children
    assert CA_FILE_ENV not in env


@pytest.mark.parametrize("kind", ["connector", "flow", "notebook"])
async def test_the_child_trusts_the_checked_bundle_not_the_file_changed_on_disk(
    kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    internal_ca: Issued,
    children: list[dict[str, str]],
) -> None:
    """The file is replaced after the start check by another CA: a new child still trusts
    exactly the set the parent checked (and ``/readyz`` reports), not the new file."""
    ca_file = tmp_path / "connector-ca.pem"
    ca_file.write_bytes(internal_ca.pem)
    configure_connector_ca(ca_file)
    other = make_ca("Unchecked CA (test)")
    ca_file.write_bytes(other.pem)
    async with tls_server(tmp_path, make_server(other)) as port:
        monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
        monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", f"http://127.0.0.1:{port}")
        summary = await spawn_sites(tmp_path)[kind]()
    found = findings(summary, tmp_path, kind)
    assert found == {
        "confined": None,
        "inside": True,
        "fingerprints": [internal_ca.fingerprint],
        "handshake": "SSLCertVerificationError",
    }
