"""VL-11 (OS-003): a value of the owner's site in a file git would publish is refused, and
never printed.

Every value here is planted, fictional and from the documentation ranges or invented: the
tests build their own site folder in a scratch repository. The owner's real files are only
read by the repository test, which prints nothing but the summary.
"""

from pathlib import Path
from typing import Final

import pytest
from lint_repository import ROOT, commit, git, write

from vibesoar_lint.catalog_rules import (
    BAD_PRIVATE,
    GOOD_PRIVATE,
    PRIVATE_SITE_EXAMPLE,
    PRIVATE_WORDS_EXAMPLE,
    VL_11,
)
from vibesoar_lint.cli import run
from vibesoar_lint.private_scan import (
    RULE,
    SITE_DIR,
    SITE_FILE,
    WORDS_FILE,
    PrivateScanError,
    Sources,
    load_needles,
    private_findings,
)

OWNER_ONLY: Final = 0o600
OTHERS_READ: Final = 0o644
PROXY: Final = "198.51.100.20"
TEST_HOST: Final = "soc-test.lab.example"
SHORT_USER: Final = "ana"
SECOND_USER: Final = "quill"
NAME: Final = "Rosalind Quentin"
EMAIL: Final = "rq.private@mail.lab.example"
LAN_RANGE: Final = "198.51.100.64/27"
LAN_ADDRESS: Final = "198.51.100.70"
OUTSIDE_LAN: Final = "198.51.100.200"
EXAMPLE_PROXY: Final = "192.0.2.49"
EXAMPLE_USER: Final = "deploy-user"
PLANTED: Final = (PROXY, TEST_HOST, SHORT_USER, SECOND_USER, NAME, EMAIL, LAN_ADDRESS)

SITE: Final = f"""# a scratch site file
KNOTS_SITE_PROXY={PROXY}
KNOTS_SITE_TEST_HOSTNAME={TEST_HOST}
KNOTS_SITE_LOCAL_USERS={SHORT_USER},{SECOND_USER}
KNOTS_SITE_LAN_RANGE={LAN_RANGE}
KNOTS_SITE_GIT_ORIGIN=
"""
WORDS: Final = f"# names the owner never publishes\n\n{NAME}\n{EMAIL}\n"


def site_folder(root: Path, site: str | None = SITE, words: str | None = WORDS) -> Path:
    folder = root / SITE_DIR
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in ((SITE_FILE, site), (WORDS_FILE, words)):
        if text is not None:
            (folder / name).write_text(text, encoding="utf-8")
            (folder / name).chmod(OWNER_ONLY)
    return folder


def scratch(tmp_path: Path) -> Path:
    git(tmp_path, "init", "--quiet", "--initial-branch=main")
    write(tmp_path, ".gitignore", "/infra/site/site.env\n/infra/site/private-words.txt\n/var/\n")
    return tmp_path


def scan(root: Path, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    code = run(["--root", str(root), *args, "private"])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def findings_of(output: str) -> list[str]:
    return [
        line.strip()
        for line in output.splitlines()
        if line.startswith("  ") and not line.startswith(("  fix: ", "  example: "))
    ]


def assert_no_value_printed(output: str) -> None:
    for value in PLANTED:
        assert value.lower() not in output.lower()


def test_a_planted_value_is_found_by_file_line_and_key_and_never_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root)
    write(root, "docs/deploy.md", f"Intro\nproxy at {PROXY}\nopen https://{TEST_HOST}/\n")
    write(root, "docs/people.md", f"\n\nask {NAME.upper()} or {EMAIL}\n")
    commit(root, "planted")
    write(root, "notes/untracked.md", f"lan {LAN_ADDRESS} and not {OUTSIDE_LAN}\n")
    code, output = scan(root, capsys)
    assert code == 1
    assert_no_value_printed(output)
    found = findings_of(output)
    assert any(
        line.startswith("docs/deploy.md:2 ") and "KNOTS_SITE_PROXY" in line for line in found
    )
    assert any(
        line.startswith("docs/deploy.md:3 ") and "KNOTS_SITE_TEST_HOSTNAME" in line
        for line in found
    )
    assert any(line.startswith("docs/people.md:3 ") and "line 3 of" in line for line in found)
    assert any(line.startswith("docs/people.md:3 ") and "line 4 of" in line for line in found)
    assert any(
        line.startswith("notes/untracked.md:1 ") and "inside KNOTS_SITE_LAN_RANGE" in line
        for line in found
    )
    assert len(found) == 5
    assert f"{RULE.id} {RULE.title} (blocking): 5 findings" in output
    assert f"  fix: {RULE.fix}" in output


def test_a_value_matches_as_a_whole_word_ignoring_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root, words=None)
    write(
        root,
        "src/fields.py",
        "banana = 1\nanaCount = 2\nfield_ana = 3\nana2 = 4\n"
        "home = '/home/ANA/x'\nhost = 'ana-laptop'\nusers = 'Quill'\n",
    )
    commit(root, "words")
    code, output = scan(root, capsys)
    assert code == 1
    lines = sorted(line.split(" ", 1)[0] for line in findings_of(output))
    assert lines == ["src/fields.py:5", "src/fields.py:6", "src/fields.py:7"]
    assert "value 1 of KNOTS_SITE_LOCAL_USERS" in output
    assert "value 2 of KNOTS_SITE_LOCAL_USERS" in output
    assert_no_value_printed(output)


def test_every_address_inside_the_lan_counts_and_others_do_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root, words=None)
    write(
        root,
        "infra/hosts.txt",
        "198.51.100.64\n198.51.100.95/32\n198.51.100.96\n198.51.100.63\n1198.51.100.70\n",
    )
    commit(root, "lan")
    code, output = scan(root, capsys)
    assert code == 1
    assert sorted(line.split(" ", 1)[0] for line in findings_of(output)) == [
        "infra/hosts.txt:1",
        "infra/hosts.txt:2",
    ]


def test_a_path_and_a_symlink_target_are_scanned_and_the_path_is_masked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root, words=None)
    write(root, f"docs/{TEST_HOST}.md", "clean\n")
    (root / "docs" / "home").symlink_to(f"/home/{SECOND_USER}/knots")
    commit(root, "paths")
    code, output = scan(root, capsys)
    assert code == 1
    assert_no_value_printed(output)
    found = findings_of(output)
    assert "docs/<the value of KNOTS_SITE_TEST_HOSTNAME>.md the file's path holds" in "\n".join(
        found
    )
    assert any(line.startswith("docs/home the symlink's target holds") for line in found)


def test_ignored_files_are_not_published_and_not_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root)
    write(root, "var/scratch.log", f"{PROXY} {NAME}\n")
    write(root, "README.md", "clean\n")
    commit(root, "ignored")
    code, output = scan(root, capsys)
    assert code == 0
    assert output.splitlines()[-1] == f"vs-repo-lint: no findings; ran {RULE.id}"


def test_a_placeholder_left_in_place_is_skipped_only_when_it_documents(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    folder = site_folder(
        root,
        site=f"KNOTS_SITE_PROXY={EXAMPLE_PROXY}\nKNOTS_SITE_REMOTE_USER={EXAMPLE_USER}\n"
        "KNOTS_SITE_LAN_RANGE=192.0.2.0/24\nKNOTS_SITE_DOMAIN=site.example\n",
        words=None,
    )
    (folder / "site.env.example").write_text(
        f"KNOTS_SITE_PROXY={EXAMPLE_PROXY}\nKNOTS_SITE_REMOTE_USER={EXAMPLE_USER}\n"
        "KNOTS_SITE_LAN_RANGE=192.0.2.0/24\nKNOTS_SITE_DOMAIN=site.example\n",
        encoding="utf-8",
    )
    write(
        root,
        "docs/guide.md",
        f"proxy {EXAMPLE_PROXY}, host 192.0.2.91, git.site.example\nssh {EXAMPLE_USER}@host\n",
    )
    commit(root, "placeholders")
    code, output = scan(root, capsys)
    assert code == 1
    found = findings_of(output)
    assert [line.split(" ", 1)[0] for line in found] == [
        "docs/guide.md:2",
        "infra/site/site.env.example:2",
    ]
    assert all("the value of KNOTS_SITE_REMOTE_USER" in line for line in found)


def test_a_documentation_value_that_differs_from_the_placeholder_is_found(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    folder = site_folder(root, site="KNOTS_SITE_PROXY=192.0.2.50\n", words=None)
    (folder / "site.env.example").write_text(f"KNOTS_SITE_PROXY={EXAMPLE_PROXY}\n", "utf-8")
    write(root, "docs/guide.md", "proxy 192.0.2.50\n")
    commit(root, "differs")
    code, output = scan(root, capsys)
    assert code == 1
    assert findings_of(output)[0].startswith("docs/guide.md:1 ")


def test_a_key_made_public_is_skipped_and_every_other_value_is_still_found(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(
        root,
        site=f"{SITE}KNOTS_SITE_GIT_USER={SECOND_USER}-hub\n"
        "KNOTS_SITE_PUBLIC_KEYS=KNOTS_SITE_GIT_USER,KNOTS_SITE_TEST_HOSTNAME\n",
        words=f"{WORDS}{SECOND_USER}-hub\n",
    )
    write(
        root,
        "SECURITY.md",
        f"https://github.example/{SECOND_USER}-hub/knots\n{TEST_HOST}\n{PROXY}\n"
        "KNOTS_SITE_PUBLIC_KEYS=KNOTS_SITE_GIT_USER\n",
    )
    commit(root, "public")
    code, output = scan(root, capsys)
    assert code == 1
    assert [line.split(" ", 1)[0] for line in findings_of(output)] == [
        "SECURITY.md:1",
        "SECURITY.md:3",
    ]
    assert "line 5 of the deny list" in findings_of(output)[0]
    assert "the value of KNOTS_SITE_PROXY" in findings_of(output)[1]
    assert "(2 keys made public by KNOTS_SITE_PUBLIC_KEYS skipped)" in output
    assert_no_value_printed(output)


@pytest.mark.parametrize(
    ("listed", "refusal"),
    [
        ("KNOTS_SITE_PROXY,KNOTS_SITE_GIT_HOST", "names KNOTS_SITE_GIT_HOST, which the file"),
        ("KNOTS_SITE_PUBLIC_KEYS", "names itself"),
        (f"KNOTS_SITE_PROXY,{PROXY}", "item 2 is not a KNOTS_SITE_<NAME> key"),
    ],
)
def test_a_public_key_the_file_does_not_hold_or_the_list_itself_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], listed: str, refusal: str
) -> None:
    root = scratch(tmp_path)
    site_folder(root, site=f"{SITE}KNOTS_SITE_PUBLIC_KEYS={listed}\n")
    write(root, "docs/a.md", f"{PROXY}\n")
    commit(root, "refused")
    code, output = scan(root, capsys)
    assert code == 2
    assert refusal in output
    assert_no_value_printed(output)


def test_without_a_site_file_the_deny_list_alone_is_used(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root, site=None)
    write(root, "docs/a.md", f"{PROXY}\n{NAME}\n")
    commit(root, "words only")
    code, output = scan(root, capsys)
    assert code == 1
    assert [line.split(" ", 1)[0] for line in findings_of(output)] == ["docs/a.md:2"]
    assert f"there is no {SITE_DIR}/{SITE_FILE}, so it looked for the deny list" in output


def test_without_either_file_the_scan_says_so_and_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    write(root, "docs/a.md", f"{PROXY}\n")
    commit(root, "stranger")
    code, output = scan(root, capsys)
    assert code == 0
    assert "nothing private to look for, so the scan passes" in output
    assert load_needles(root / SITE_DIR)[1] == Sources(site_file=False, words_file=False)


def test_a_site_dir_given_that_holds_neither_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    (tmp_path / "empty").mkdir()
    code, output = scan(root, capsys, "--site-dir", str(tmp_path / "empty"))
    assert code == 2
    assert "holds no site file and no deny list" in output
    assert str(tmp_path) not in output


def test_another_tree_is_scanned_with_the_site_dir_of_this_checkout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    folder = site_folder(checkout)
    (tmp_path / "export").mkdir()
    export = scratch(tmp_path / "export")
    write(export, "docs/a.md", f"{PROXY}\n")
    commit(export, "export")
    code, output = scan(export, capsys, "--site-dir", str(folder))
    assert code == 1
    assert [line.split(" ", 1)[0] for line in findings_of(output)] == ["docs/a.md:1"]
    assert "the --site-dir folder" in output
    assert str(tmp_path) not in output


@pytest.mark.parametrize("name", [SITE_FILE, WORDS_FILE])
def test_a_file_others_may_read_is_refused_without_its_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    root = scratch(tmp_path)
    folder = site_folder(root)
    (folder / name).chmod(OTHERS_READ)
    code, output = scan(root, capsys)
    assert code == 2
    assert "chmod 600" in output
    assert_no_value_printed(output)


def test_a_malformed_site_file_is_refused_without_its_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    site_folder(root, site=f"KNOTS_SITE_PROXY={PROXY}\nKNOTS_SITE_LAN_RANGE={NAME.split()[0]}\n")
    with pytest.raises(PrivateScanError, match="KNOTS_SITE_LAN_RANGE is not a network"):
        load_needles(root / SITE_DIR)
    code, output = scan(root, capsys)
    assert code == 2
    assert_no_value_printed(output)


def test_all_runs_vl_11_with_the_other_rules(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = scratch(tmp_path)
    write(root, "packages/lint/scope.json", (ROOT / "packages/lint/scope.json").read_text())
    site_folder(root)
    write(root, "docs/a.md", f"{PROXY}\n")
    commit(root, "all")
    assert run(["--root", str(root), "all"]) == 1
    output = capsys.readouterr().out
    assert f"{RULE.id} {RULE.title} (blocking): 1 finding" in output
    assert output.splitlines()[-1].endswith("; ran VL-1, VL-4, VL-5, VL-7, VL-8, VL-10, VL-11")
    assert_no_value_printed(output)


def test_the_catalog_examples_bad_is_found_and_good_is_clean(tmp_path: Path) -> None:
    root = scratch(tmp_path)
    site_folder(root, site=PRIVATE_SITE_EXAMPLE, words=PRIVATE_WORDS_EXAMPLE)
    write(root, "bad.md", BAD_PRIVATE)
    write(root, "good.md", GOOD_PRIVATE)
    commit(root, "catalog")
    needles, _ = load_needles(root / SITE_DIR)
    found = private_findings(root, needles)
    assert {finding.path for finding in found} == {"bad.md"}
    assert {finding.line for finding in found} == {1, 2, 3}
    assert (VL_11.bad[0].text, VL_11.good[0].text) == (BAD_PRIVATE, GOOD_PRIVATE)


def test_the_repository_holds_no_value_of_the_owners_site(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run(["--root", str(ROOT), "private"])
    lines = capsys.readouterr().out.splitlines()
    assert code == 0, f"{len(lines) - 2} lines of findings: run `uv run vs-repo-lint private`"
