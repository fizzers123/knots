"""The web container's headers (``infra/docker/nginx.conf``), checked statically.

The same ZAP passive rules as for the API: 10020, 10038, 10055, 10021, 10035, 10063,
90004, 10036. Verified once against the running container as well (see the threat model).
"""

import re

import pytest

from .conftest import REPO

NGINX = REPO / "infra" / "docker" / "nginx.conf"
INDEX = REPO / "apps" / "web" / "index.html"


def _config() -> str:
    lines = [line.split("#", 1)[0] for line in NGINX.read_text(encoding="utf-8").splitlines()]
    return "\n".join(lines)


def _blocks(config: str, keyword: str) -> list[str]:
    """Bodies of ``keyword ... { ... }`` blocks (no nesting inside them)."""
    return re.findall(keyword + r"[^{]*\{([^{}]*)\}", config)


def headers() -> dict[str, str]:
    found: dict[str, str] = {}
    for match in re.finditer(r'add_header\s+(\S+)\s+("[^"]*"|\S+)\s+always\s*;', _config()):
        found[match.group(1).lower()] = match.group(2).strip('"')
    return found


def header_map(variable: str) -> dict[str, str]:
    """``map <source> $<variable> { <key> <value>; ... }``: values by key, quotes removed."""
    match = re.search(r"map \$\S+ \$" + variable + r" \{([^}]*)\}", _config())
    assert match is not None, variable
    found: dict[str, str] = {}
    for line in match.group(1).strip().splitlines():
        key, value = line.strip().rstrip(";").split(None, 1)
        found[key] = value.strip().strip('"')
    return found


def csp() -> str:
    """The SPA's CSP: what every response but the editor's carries (NB-073)."""
    assert headers()["content-security-policy"] == "$vibesoar_csp"
    return header_map("vibesoar_csp")["default"]


def meta_csp() -> str:
    match = re.search(
        r'http-equiv="Content-Security-Policy"\s+content="([^"]*)"',
        INDEX.read_text(encoding="utf-8"),
    )
    assert match is not None
    return match.group(1)


def test_every_add_header_is_sent_always() -> None:
    """Without ``always`` nginx omits the header on 4xx/5xx answers."""
    total = len(re.findall(r"\badd_header\b", _config()))
    assert total == len(headers())


def test_no_location_redefines_headers() -> None:
    for body in _blocks(_config(), "location"):
        assert "add_header" not in body


def test_header_csp_is_the_meta_csp_plus_frame_ancestors() -> None:
    assert csp() == meta_csp() + "; frame-ancestors 'none'"


def test_web_csp_has_no_weak_sources() -> None:
    spa = csp()
    for weak in ("'unsafe-inline'", "'unsafe-eval'", " * ", "data:", "http:", "https:"):
        assert weak not in f" {spa} "
    assert "default-src 'none'" in spa


def test_only_the_editor_gets_another_policy() -> None:
    """NB-073: the CSP and framing maps have exactly two entries, keyed on a variable that
    only the /editor/ location sets (before its rewrite); every other response gets the
    SPA's policy and DENY."""
    assert set(header_map("vibesoar_csp")) == {"default", "editor"}
    assert header_map("vibesoar_frame_options") == {"default": "DENY", "editor": "SAMEORIGIN"}
    assert headers()["x-frame-options"] == "$vibesoar_frame_options"
    assert re.search(r"map \$vibesoar_headers \$vibesoar_csp \{", _config())
    setters = re.findall(r"set \$vibesoar_headers (\S+);", _config())
    assert setters == ["editor"]
    editor = re.search(r"location /editor/ \{([^}]*)\}", _config())
    assert editor is not None
    body = editor.group(1)
    assert body.index("set $vibesoar_headers editor;") < body.index("rewrite ")


EDITOR_SOURCES = frozenset(
    {"'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "blob:", "data:"}
)
WEBVIEW_RESOURCES = "https://*.vscode-resource.knots.invalid"
"""code-server's webview resources after the image's rewrite (infra/editor/
code-server-patch.json): ``.invalid`` never resolves (RFC 6761); the webview's service
worker answers them in the browser."""


def test_the_editor_csp_allows_its_own_origin_only() -> None:
    """code-server's own CSP (nonces) is enforced too; this one only narrows it: never a
    routable remote origin, a scheme source or a wildcard (only the webview resources'
    ``.invalid`` host, which cannot resolve); connections, frames and framing stay on
    this origin; inline and eval only for scripts and styles, data: only for images."""
    directives = {
        part.split()[0]: part.split()[1:]
        for part in header_map("vibesoar_csp")["editor"].split(";")
        if part.strip()
    }
    for name, sources in directives.items():
        assert set(sources) <= EDITOR_SOURCES | {WEBVIEW_RESOURCES}, name
        for source in sources:
            if source.startswith("https:"):
                assert source.endswith(".invalid"), source
    assert {n for n, sources in directives.items() if WEBVIEW_RESOURCES in sources} == {
        "script-src",
        "style-src",
        "img-src",
        "font-src",
        "base-uri",
    }
    assert directives["default-src"] == ["'self'"]
    assert directives["connect-src"] == ["'self'"]
    assert directives["frame-src"] == ["'self'"]
    assert directives["frame-ancestors"] == ["'self'"]
    assert directives["object-src"] == ["'none'"]
    assert directives["base-uri"] == ["'self'", WEBVIEW_RESOURCES]
    assert directives["form-action"] == ["'self'"]
    for name, sources in directives.items():
        if "'unsafe-inline'" in sources or "'unsafe-eval'" in sources:
            assert name in ("script-src", "style-src"), name
        if "data:" in sources:
            assert name == "img-src", name


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-embedder-policy", "require-corp"),
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
    ],
)
def test_required_header(name: str, value: str) -> None:
    assert headers()[name] == value


def test_permissions_policy_matches_the_api() -> None:
    from vibesoar_api.security.headers import PERMISSIONS_POLICY

    assert headers()["permissions-policy"] == PERMISSIONS_POLICY


def test_server_version_is_hidden_and_only_reads_are_served() -> None:
    config = _config()
    assert re.search(r"server_tokens\s+off;", config)
    assert re.search(r"if \(\$request_method !~ \^\(GET\|HEAD\)\$\)\s*\{\s*return 405;", config)


def test_html_is_revalidated_and_assets_are_immutable() -> None:
    config = _config()
    assert headers()["cache-control"] == "$vibesoar_cache_control"
    assert '~^/assets/ "public, max-age=31536000, immutable";' in config
    assert re.search(r'default\s+"no-cache";', config)


def test_api_is_proxied_and_only_the_static_site_refuses_writes() -> None:
    """The web container proxies /api/ to the API; the 405 rule covers the static files
    only, so API writes (comments, decisions) reach the API's own checks."""
    config = _config()
    assert re.search(
        r"location /api/ \{[^}]*resolver 127\.0\.0\.11[^}]*"
        r"set \$api_upstream http://api:8000;[^}]*proxy_pass \$api_upstream;",
        config,
    )
    server_level = re.sub(r"location[^{]*\{(?:[^{}]|\{[^{}]*\})*\}", "", config)
    assert "$request_method" not in server_level
    assert re.search(
        r"location / \{\s*if \(\$request_method !~ \^\(GET\|HEAD\)\$\)\s*\{\s*return 405;", config
    )
