"""Profiles and validation of ``SecuritySettings`` (review M2, M3, L3)."""

import pytest
from pydantic import ValidationError

from vibesoar_api.security import DbRoleCheck, SecuritySettings, server_options
from vibesoar_api.security.settings import origin_of

from .conftest import PRODUCTION, WEB, settings

BANK = "https://soar.bank.example"


def test_local_web_origin_means_local_profile() -> None:
    config = settings()
    assert config.environment is None
    assert config.profile == "local"
    assert config.db_role_check is DbRoleCheck.WARN
    assert config.cors_origins == (WEB,)
    assert config.allowed_hosts == ("*",)
    assert config.send_hsts is False


@pytest.mark.parametrize("web", [BANK, "http://10.1.2.3:5173", "https://localhost.bank.example"])
def test_without_environment_a_non_local_origin_means_production(web: str) -> None:
    """A forgotten VIBESOAR_ENVIRONMENT fails closed (review M3)."""
    if web.startswith("http://"):
        with pytest.raises(ValidationError, match="https"):
            settings(auth_web_base_url=web)
        return
    config = settings(auth_web_base_url=web)
    assert config.profile == "production"
    assert config.db_role_check is DbRoleCheck.STRICT
    assert config.send_hsts is True


def test_explicit_local_wins_over_the_origin() -> None:
    assert settings(environment="local", auth_web_base_url=BANK).profile == "local"


def test_production_defaults() -> None:
    config = settings(**PRODUCTION)
    assert config.db_role_check is DbRoleCheck.STRICT
    assert config.send_hsts is True
    assert config.cors_origins == (BANK,)
    assert config.allowed_hosts == ("testserver",)


def test_production_allowed_hosts_default_to_the_web_host() -> None:
    config = settings(environment="production", auth_web_base_url=BANK)
    assert config.allowed_hosts == ("soar.bank.example",)


@pytest.mark.parametrize("mode", ["warn", "off"])
def test_production_refuses_anything_but_strict(mode: str) -> None:
    with pytest.raises(ValidationError, match="always strict"):
        settings(**PRODUCTION, security_db_role_check=mode)


def test_production_accepts_strict_explicitly() -> None:
    assert settings(**PRODUCTION, security_db_role_check="strict").db_role_check is (
        DbRoleCheck.STRICT
    )


@pytest.mark.parametrize("mode", ["warn", "off", "strict"])
def test_local_may_choose_any_mode(mode: str) -> None:
    assert settings(security_db_role_check=mode).db_role_check is DbRoleCheck(mode)


def test_production_refuses_plain_http_origins() -> None:
    with pytest.raises(ValidationError, match="https"):
        settings(environment="production", auth_web_base_url="http://soar.bank.example")
    with pytest.raises(ValidationError, match="https"):
        settings(**PRODUCTION, security_cors_origins=["http://other.bank.example"])


@pytest.mark.parametrize("wildcard", ["*", " * "])
def test_wildcard_origin_is_refused(wildcard: str) -> None:
    with pytest.raises(ValidationError, match="wildcard"):
        settings(security_cors_origins=[wildcard])


def test_wildcard_host_is_refused_in_production() -> None:
    with pytest.raises(ValidationError, match="wildcard"):
        settings(**PRODUCTION | {"security_allowed_hosts": ["*"]})


@pytest.mark.parametrize("bad", ["*evil", "a*.example", "x.*.example"])
def test_malformed_host_wildcards_are_refused(bad: str) -> None:
    with pytest.raises(ValidationError, match="wildcard"):
        settings(security_allowed_hosts=[bad])


def test_origins_are_normalised_and_deduplicated() -> None:
    config = settings(
        security_cors_origins="HTTPS://Web.Bank.Example:443/app/, http://127.0.0.1:5173/"
    )
    assert config.cors_origins == (WEB, "https://web.bank.example")


@pytest.mark.parametrize(
    "bad", ["ftp://x.example", "not a url", "https://user:pw@x.example", "javascript:alert(1)"]
)
def test_invalid_origins_are_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="origin"):
        origin_of(bad)


def test_environment_variables_are_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "production")
    monkeypatch.setenv("VIBESOAR_AUTH_WEB_BASE_URL", BANK)
    monkeypatch.setenv("VIBESOAR_TRUSTED_PROXIES", "192.0.2.1, 198.51.100.0/24")
    monkeypatch.setenv("VIBESOAR_SECURITY_ALLOWED_HOSTS", "soar.bank.example,*.bank.example")
    monkeypatch.setenv("VIBESOAR_SECURITY_RATE_LIMIT_AUTH_PER_WINDOW", "7")
    config = SecuritySettings()
    assert config.profile == "production"
    assert config.trusted_proxies == ["192.0.2.1", "198.51.100.0/24"]
    assert config.allowed_hosts == ("soar.bank.example", "*.bank.example")
    assert config.security_rate_limit_auth_per_window == 7


def test_unknown_environment_is_refused() -> None:
    with pytest.raises(ValidationError):
        settings(environment="staging")


def test_server_options_trust_only_the_named_proxies() -> None:
    options = server_options(
        settings(**PRODUCTION | {"trusted_proxies": ["192.0.2.1", "10.0.0.0/8"]})
    )
    assert options.proxy_headers is True
    assert options.forwarded_allow_ips == "192.0.2.1,10.0.0.0/8"
    assert options.server_header is False


def test_local_without_proxies_trusts_no_forwarding_header() -> None:
    options = server_options(settings())
    assert options.proxy_headers is False
    assert options.forwarded_allow_ips == ""
    assert options.server_header is False


def test_production_server_requires_trusted_proxies() -> None:
    config = settings(environment="production", auth_web_base_url=BANK)
    with pytest.raises(ValueError, match="TRUSTED_PROXIES"):
        server_options(config)


@pytest.mark.parametrize("bad", ["*", "proxy.bank.example", "192.0.2.300"])
def test_trusted_proxies_must_be_addresses(bad: str) -> None:
    with pytest.raises(ValidationError, match="address or network"):
        settings(trusted_proxies=[bad])


def test_main_passes_the_server_options(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    from vibesoar_api import __main__ as entry

    seen: dict[str, object] = {}

    def fake_run(app: str, **kwargs: object) -> None:
        seen.update(kwargs, app=app)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    monkeypatch.setenv("VIBESOAR_TRUSTED_PROXIES", "192.0.2.1")
    entry.main()
    assert seen["server_header"] is False
    assert seen["proxy_headers"] is True
    assert seen["forwarded_allow_ips"] == "192.0.2.1"
