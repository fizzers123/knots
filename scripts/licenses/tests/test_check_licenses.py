"""The image check of ``scripts/check_licenses.py`` (ADR 0026 I2 to I4), on small trees of
compose files in a temporary folder, and once on the repository itself."""

import importlib.util
import textwrap
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_licenses", ROOT / "scripts" / "check_licenses.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = _script()

ALLOWLIST = f"""
allowed = ["Apache-2.0", "MIT"]

[exceptions]

[images.keycloak]
image = "quay.io/keycloak/keycloak:26.8.0"
digest = "{DIGEST}"
program = "Keycloak 26.8.0"
license = "Apache-2.0"
reviewed = 2026-11-14
reason = "the identity provider"
"""


def _tree(tmp_path: Path, compose: str, allowlist: str = ALLOWLIST) -> Path:
    infra = tmp_path / "infra"
    infra.mkdir(parents=True)
    (tmp_path / "licenses-allowlist.toml").write_text(allowlist, encoding="utf-8")
    (infra / "docker-compose.yml").write_text(textwrap.dedent(compose), encoding="utf-8")
    return tmp_path


def _images(root: Path) -> int:
    result = CHECK.main(["--images"], root=root)
    assert isinstance(result, int)
    return result


def test_an_unlisted_image_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path, f"services:\n  db:\n    image: postgres:16.14-alpine@{DIGEST}\n")
    assert _images(root) == 1
    out = capsys.readouterr().out
    assert "infra/docker-compose.yml:3: postgres:16.14-alpine is not listed in [images]" in out


def test_another_version_of_a_listed_image_is_unlisted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    compose = f"services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.9.0@{DIGEST}\n"
    assert _images(_tree(tmp_path, compose)) == 1
    assert "keycloak:26.9.0 is not listed" in capsys.readouterr().out


def test_a_listed_image_with_another_digest_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    compose = f"services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.8.0@{OTHER}\n"
    assert _images(_tree(tmp_path, compose)) == 1
    out = capsys.readouterr().out
    assert f"must be pinned as quay.io/keycloak/keycloak:26.8.0@{DIGEST}, not {OTHER}" in out


def test_a_listed_image_without_its_digest_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    compose = "services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.8.0\n"
    assert _images(_tree(tmp_path, compose)) == 1
    assert "(no digest)" in capsys.readouterr().out


def test_a_listed_image_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    compose = f"""\
    services:
      kc:
        image: "quay.io/keycloak/keycloak:26.8.0@{DIGEST}" # quoted, with a comment
    """
    assert _images(_tree(tmp_path, compose)) == 0
    assert "1 third-party image references against 1 listed images, 0 not allowed" in (
        capsys.readouterr().out
    )


def test_our_own_images_are_ignored(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    compose = f"""\
    x-backend-image: &backend-image knots-backend:${{E2E_IMAGE_TAG:-e2e}}
    services:
      api:
        image: knots-backend:dev
      worker:
        image: knots-backend:dev${{KNOTS_WORKER_VARIANT:-}}
      migrate:
        image: *backend-image
      editor:
        image: ${{KNOTS_EDITOR_IMAGE:-knots-editor:dev}}
      homelab:
        image: knots-backend:${{KNOTS_IMAGE_TAG:-homelab}}
      kc:
        image: quay.io/keycloak/keycloak:26.8.0@{DIGEST}
    """
    assert _images(_tree(tmp_path, compose)) == 0
    assert "checked 1 third-party image references" in capsys.readouterr().out


def test_only_knots_images_are_our_own(tmp_path: Path) -> None:
    assert CHECK.OWN_IMAGE_PREFIXES == ("knots-",)
    compose = """\
    services:
      api:
        image: knots-like-backend:dev
      other:
        image: soar-backend:dev
    """
    assert _images(_tree(tmp_path, compose)) == 1


def test_an_alias_and_a_default_naming_a_third_party_image_are_checked(tmp_path: Path) -> None:
    compose = """\
    x-db: &db postgres:16.14-alpine
    services:
      a:
        image: *db
      b:
        image: ${DB_IMAGE:-postgres:17.0-alpine}
    """
    root = _tree(tmp_path, compose)
    assert _images(root) == 1
    found = [value for _, value in CHECK.compose_images(root / "infra" / "docker-compose.yml")]
    assert found == ["postgres:16.14-alpine", "postgres:17.0-alpine"]


def test_compose_files_in_subfolders_and_the_e2e_stack_are_checked(tmp_path: Path) -> None:
    root = _tree(tmp_path, "services: {}\n")
    (root / "infra" / "homelab").mkdir()
    (root / "infra" / "homelab" / "docker-compose.homelab.yml").write_text(
        "services:\n  caddy:\n    image: caddy:2.10.2-alpine\n", encoding="utf-8"
    )
    (root / "e2e" / "stack").mkdir(parents=True)
    (root / "e2e" / "stack" / "docker-compose.isolated.yml").write_text(
        "services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.8.0\n", encoding="utf-8"
    )
    assert [p.relative_to(root).as_posix() for p in CHECK.compose_files(root)] == [
        "e2e/stack/docker-compose.isolated.yml",
        "infra/docker-compose.yml",
        "infra/homelab/docker-compose.homelab.yml",
    ]
    assert _images(root) == 1


def _entry(license_name: str, extra: str = "") -> str:
    return ALLOWLIST.replace('license = "Apache-2.0"', f'license = "{license_name}"\n{extra}')


@pytest.mark.parametrize(
    "license_name",
    ["AGPL-3.0-only", "SSPL-1.0", "BUSL-1.1", "Elastic-2.0", "MIT AND Commons Clause"],
)
def test_a_network_copyleft_or_source_available_main_program_never_passes(
    tmp_path: Path, license_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    allowlist = _entry(license_name, 'exception = "someone said so"')
    compose = f"services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.8.0@{DIGEST}\n"
    assert _images(_tree(tmp_path, compose, allowlist)) == 1
    assert "needs a decision of the user and Legal (ADR 0026 I3)" in capsys.readouterr().out


def test_a_main_program_licence_off_the_allowlist_needs_an_exception(tmp_path: Path) -> None:
    compose = f"services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.8.0@{DIGEST}\n"
    assert _images(_tree(tmp_path / "a", compose, _entry("PostgreSQL"))) == 1
    with_reason = _entry("PostgreSQL", 'exception = "permissive, BSD-like"')
    assert _images(_tree(tmp_path / "b", compose, with_reason)) == 0


def test_an_entry_without_its_review_fields_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    allowlist = ALLOWLIST.replace('reason = "the identity provider"\n', "")
    compose = f"services:\n  kc:\n    image: quay.io/keycloak/keycloak:26.8.0@{DIGEST}\n"
    assert _images(_tree(tmp_path, compose, allowlist)) == 1
    assert "[images.keycloak] lacks reason" in capsys.readouterr().out


def test_list_images_prints_the_pinned_references(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path, "services: {}\n")
    assert CHECK.main(["--list-images"], root=root) == 0
    assert capsys.readouterr().out == f"keycloak quay.io/keycloak/keycloak:26.8.0@{DIGEST}\n"


def test_every_third_party_image_of_the_repository_is_listed_and_pinned(
    capsys: pytest.CaptureFixture[str],
) -> None:
    checked = _images(ROOT)
    out = capsys.readouterr().out
    assert checked == 0, out
    listed = CHECK.main(["--list-images"], root=ROOT)
    assert listed == 0
    names = [line.split()[0] for line in capsys.readouterr().out.splitlines()]
    assert {"postgres", "keycloak", "openbao"} <= set(names)
