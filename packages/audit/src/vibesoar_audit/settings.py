"""Audit configuration, read from ``VIBESOAR_AUDIT_*`` environment variables or ``.env``."""

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_audit.export import ExportFormat


class AuditSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_AUDIT_", env_file=".env", extra="ignore")

    chain_id: str = Field(default="vibesoar-dev", min_length=1, max_length=200)
    """Deployment chain id; the genesis ``prevHash`` is derived from it. Never change it."""
    db_role: str | None = "audit_append"
    """Role the writer switches to with ``SET LOCAL ROLE``. Empty: keep the login role."""
    batch_size: int = 500
    export_format: ExportFormat = ExportFormat.JSONL
    export_target: str = "-"
    """``-``, a file path, ``udp://``, ``tcp://`` or ``tls://host:port``."""
    syslog_hostname: str | None = None
    """HOSTNAME in syslog headers. Defaults to the machine's host name."""
    tls_ca_file: str | None = None
    checkpoint_file: Path | None = None
    """Append-only JSON-lines file of signed checkpoints, outside the database."""
    checkpoint_key_ref: str = "audit/checkpoint-hmac-key"
    """Secrets provider reference of the checkpoint HMAC key (at least 32 bytes)."""
    secrets_file: Path = Path("secrets/dev-secrets.json")
    """Development secrets provider file (``DevFileSecretsProvider``)."""

    @field_validator("db_role", "syslog_hostname", "tls_ca_file", "checkpoint_file", mode="before")
    @classmethod
    def _empty_is_none(cls, value: object) -> object:
        return None if value == "" else value
