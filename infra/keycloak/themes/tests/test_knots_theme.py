"""The KNOTS Keycloak login theme (RD-013): no external resource, CSP-friendly, the
bundled fonts with their licence, the fields the e2e suite and the operators rely on, and
the Workstation tokens in step with the web app.

Static checks of the files in ``infra/keycloak/themes/knots``; the pages themselves are
rendered by Keycloak on a stack (README.md next to this folder).
"""

import re
from pathlib import Path

import pytest

THEMES = Path(__file__).resolve().parents[1]
THEME = THEMES / "knots" / "login"
RESOURCES = THEME / "resources"
REPO = THEMES.parents[2]
WEB_TOKENS = REPO / "apps" / "web" / "src" / "styles" / "tokens.css"

TEXT_SUFFIXES = {".ftl", ".properties", ".css", ".js", ".svg", ".html", ".json", ".md"}
FONT_FAMILIES = {
    "chivo": "Chivo Variable",
    "atkinson-hyperlegible-next": "Atkinson Hyperlegible Next Variable",
    "chivo-mono": "Chivo Mono Variable",
}
LOCALES = ("en", "de", "fr", "it")

EXTERNAL = re.compile(r"(?:\b[a-z][a-z0-9+.-]*:)?//(?!www\.w3\.org/2000/svg\b)[\w.-]+", re.I)
"""Anything that names another origin: a scheme URL or a protocol-relative one. The SVG
namespace is an identifier, not a request."""


def theme_files(*suffixes: str) -> list[Path]:
    wanted = set(suffixes) or TEXT_SUFFIXES
    return sorted(p for p in THEME.rglob("*") if p.is_file() and p.suffix in wanted)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def without_comments(text: str, suffix: str) -> str:
    """The code only: comments may name URLs (as documentation), code may not."""
    if suffix in {".css", ".js"}:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    if suffix == ".js":
        text = re.sub(r"(?m)^\s*//.*$", "", text)
    if suffix == ".ftl":
        text = re.sub(r"<#--.*?-->", "", text, flags=re.S)
    if suffix == ".properties":
        text = re.sub(r"(?m)^\s*#.*$", "", text)
    return text


def test_the_theme_has_its_files() -> None:
    for name in (
        "theme.properties",
        "template.ftl",
        "login.ftl",
        "login-otp.ftl",
        "resources/css/fonts.css",
        "resources/css/knots.css",
        "resources/js/knots-head.js",
        "resources/js/knots-login.js",
        "resources/img/favicon.svg",
        "resources/img/knots-logo.svg",
    ):
        assert (THEME / name).is_file(), name


@pytest.mark.parametrize("path", theme_files(), ids=lambda p: str(p.relative_to(THEME)))
def test_no_file_names_another_origin(path: Path) -> None:
    code = without_comments(read(path), path.suffix)
    assert EXTERNAL.findall(code) == []


def test_stylesheets_import_nothing_and_load_only_bundled_files() -> None:
    for css in theme_files(".css"):
        code = without_comments(read(css), ".css")
        assert "@import" not in code, css.name
        for ref in re.findall(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", code):
            assert not ref.startswith(("/", "data:")), f"{css.name}: {ref}"
            target = (css.parent / ref).resolve()
            assert target.is_relative_to(RESOURCES.resolve()), f"{css.name}: {ref}"
            assert target.is_file(), f"{css.name}: {ref}"


def test_templates_load_resources_only_from_keycloak() -> None:
    """Every src and href is a Keycloak URL: the theme's resources or a flow link."""
    for ftl in theme_files(".ftl"):
        code = without_comments(read(ftl), ".ftl")
        for attr, value in re.findall(r"\b(src|href)=\"([^\"]*)\"", code):
            assert value.startswith(("${url.", "${script}")), f"{ftl.name}: {attr}={value}"


def test_scripts_import_only_theme_files_and_send_nothing() -> None:
    for js in theme_files(".js"):
        code = without_comments(read(js), ".js")
        for module in re.findall(r"\bfrom\s+[\"']([^\"']+)[\"']", code):
            assert module.startswith("./"), f"{js.name}: {module}"
        assert not re.search(r"\b(fetch|XMLHttpRequest|sendBeacon|WebSocket|EventSource)\b", code)


@pytest.mark.parametrize("path", theme_files(".ftl", ".svg"), ids=lambda p: p.name)
def test_no_inline_script_or_style(path: Path) -> None:
    code = without_comments(read(path), path.suffix)
    for tag in re.findall(r"<script\b[^>]*>", code):
        assert "src=" in tag, f"inline script: {tag}"
    assert not re.search(r"\son[a-z]+\s*=", code), "inline event handler"
    assert "javascript:" not in code
    assert not re.search(r"\sstyle\s*=", code), "style attribute"
    assert "<style" not in code


def test_fonts_are_bundled_woff2_with_the_ofl_next_to_them() -> None:
    fonts = RESOURCES / "fonts"
    assert sorted(p.name for p in fonts.iterdir()) == sorted(FONT_FAMILIES)
    for folder in FONT_FAMILIES:
        files = sorted((fonts / folder).glob("*.woff2"))
        assert [f.name for f in files] == [
            f"{folder}-latin-ext-wght-normal.woff2",
            f"{folder}-latin-wght-normal.woff2",
        ]
        for woff2 in files:
            assert woff2.read_bytes()[:4] == b"wOF2", woff2.name
        licence = read(fonts / folder / "OFL.txt")
        assert "SIL OPEN FONT LICENSE Version 1.1" in licence


def test_every_font_file_is_declared_and_every_declaration_has_a_file() -> None:
    css = read(RESOURCES / "css" / "fonts.css")
    faces = re.findall(r"@font-face\s*\{(.*?)\}", css, flags=re.S)
    declared: set[str] = set()
    for face in faces:
        family = re.search(r'font-family:\s*"([^"]+)"', face)
        src = re.search(r'url\("\.\./fonts/([^"]+)"\)', face)
        assert family is not None
        assert src is not None
        folder = src.group(1).split("/")[0]
        assert family.group(1) == FONT_FAMILIES[folder]
        declared.add(src.group(1))
    bundled = {str(p.relative_to(RESOURCES / "fonts")) for p in RESOURCES.glob("fonts/*/*.woff2")}
    assert declared == bundled


def test_the_page_uses_the_three_families() -> None:
    css = read(RESOURCES / "css" / "knots.css")
    for family in FONT_FAMILIES.values():
        assert f'"{family}"' in css


def test_the_theme_loads_fonts_css_before_knots_css() -> None:
    properties = read(THEME / "theme.properties")
    styles = re.search(r"(?m)^styles=(.*)$", properties)
    assert styles is not None
    assert styles.group(1).split() == ["css/styles.css", "css/fonts.css", "css/knots.css"]


def test_sign_in_keeps_the_fields_the_e2e_suite_finds() -> None:
    login = read(THEME / "login.ftl")
    assert 'id="kc-form-login"' in login
    assert '@field.input name="username"' in login
    assert '@field.password name="password"' in login
    assert 'name="credentialId"' in login
    sign_in_button_named_login_with_id_kc_login = "@buttons.loginButton"
    assert sign_in_button_named_login_with_id_kc_login in login
    otp = read(THEME / "login-otp.ftl")
    assert 'id="kc-otp-login-form"' in otp
    one_time_code_field = '@field.input name="otp" label=msg("loginOtpOneTime")'
    assert one_time_code_field in otp
    assert 'name="selectedCredentialId"' in otp
    assert "@buttons.loginButton" in otp


def test_the_layout_keeps_the_parent_macro_sections_and_ids() -> None:
    template = read(THEME / "template.ftl")
    assert "<#macro registrationLayout" in template
    assert "<#macro username>" in template
    for section in ("header", "show-username", "form", "socialProviders", "info"):
        assert f'<#nested "{section}">' in template, section
    for element_id in (
        "kc-page-title",
        "kc-attempted-username",
        "reset-login",
        "login-select-toggle",
        "try-another-way",
        "kc-info",
    ):
        assert f'id="{element_id}"' in template, element_id


def test_the_window_has_the_green_title_bar_with_the_knot_and_knots() -> None:
    template = read(THEME / "template.ftl")
    titlebar = re.search(
        r'<header id="kc-header" class="knots-titlebar">(.*?)</header>', template, re.S
    )
    assert titlebar is not None
    assert 'class="knots-mark"' in titlebar.group(1)
    assert '${msg("knotsName")}' in titlebar.group(1)
    for locale in LOCALES:
        messages = read(THEME / "messages" / f"messages_{locale}.properties")
        assert "knotsName=KNOTS" in messages.splitlines()
        assert "knotsTagline=One platform. Every security process. Connected." in messages


TOKEN_COPIES = {
    "k-chassis": "color-chassis",
    "k-face": "color-face",
    "k-well": "color-well",
    "k-raised": "color-raised",
    "k-sunken": "color-surface-sunken",
    "k-text": "color-text",
    "k-muted": "color-text-muted",
    "k-rule": "color-border",
    "k-accent": "color-accent",
    "k-accent-hover": "color-accent-hover",
    "k-on-accent": "color-on-accent",
    "k-focus": "color-focus",
    "k-titlebar": "color-titlebar-active",
    "k-on-titlebar": "color-on-titlebar-active",
    "k-bevel-light": "color-bevel-light",
    "k-bevel-light-inner": "color-bevel-light-inner",
    "k-bevel-dark": "color-bevel-dark",
    "k-bevel-darker": "color-bevel-darker",
    "k-danger": "color-danger",
    "k-danger-subtle": "color-danger-subtle",
    "k-warning": "color-warning",
    "k-warning-subtle": "color-warning-subtle",
    "k-success": "color-success",
    "k-success-subtle": "color-success-subtle",
    "k-info": "color-severity-low",
}
"""The Workstation tokens, copied from the web app: knots.css name -> tokens.css name. Light
from :root, dark from the prefers-color-scheme block, both in tokens.css and in knots.css."""


def declarations(block: str) -> dict[str, str]:
    return dict(re.findall(r"--([\w-]+):\s*([^;]+);", block))


def light_and_dark(css: str, light_selector: str) -> tuple[dict[str, str], dict[str, str]]:
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    light = re.search(re.escape(light_selector) + r"\s*\{(.*?)\n\}", css, re.S)
    dark = re.search(r"@media \(prefers-color-scheme: dark\)\s*\{(.*?)\n\}", css, re.S)
    assert light is not None
    assert dark is not None
    return declarations(light.group(1)), declarations(dark.group(1))


@pytest.mark.skipif(not WEB_TOKENS.is_file(), reason="the web app's tokens are not here")
def test_the_colours_are_the_web_apps_tokens_in_light_and_dark() -> None:
    theme_light, theme_dark = light_and_dark(read(RESOURCES / "css" / "knots.css"), "html.knots")
    web_light, web_dark = light_and_dark(read(WEB_TOKENS), ":root")
    for ours, theirs in TOKEN_COPIES.items():
        assert theme_light[ours].lower() == web_light[theirs].lower(), f"light {ours}"
        assert theme_dark[ours].lower() == web_dark[theirs].lower(), f"dark {ours}"


def test_no_rounded_corners() -> None:
    css = without_comments(read(RESOURCES / "css" / "knots.css"), ".css")
    for value in re.findall(r"border-radius:\s*([^;}]+)", css):
        assert value.strip() == "0", value
