# Release: the public export (OS-006)

KNOTS is published with a fresh history: the public repository starts with one commit of the cleaned tree, and the private repository keeps the full history (`OPENSOURCE_BACKLOG.md`). `export-public.sh` writes that one-commit repository. It never adds a remote and never pushes. Publishing is a separate step, and the owner decides when it happens.

```sh
scripts/release/export-public.sh var/public-export --author "<name> <email>"
scripts/release/export-public.sh <dir> --author "<name> <email>" --ref main --site-dir infra/site
scripts/release/export-public.sh <dir> --author "<name> <email>" --allow-no-site   # a stranger's checkout
```

## What it does

1. **Checks the target.** `<dir>` must not exist yet or must be empty, and its parent folder must exist. When `<dir>` lies inside a working tree, that tree's `.gitignore` must ignore it (`git check-ignore`), and `<dir>` must hold none of that tree's or `<ref>`'s tracked paths. A folder inside `.git` is refused. The usual target is the git-ignored `var/public-export/` of the owner's checkout.
2. **Reads the tree from the object database.** `git archive <ref>` (default `main`) of this checkout, so untracked files, ignored files and edits in the working tree can never be included.
3. **Refuses a tracked file that `.gitignore` ignores**, and names each path. Untrack it or stop ignoring it, then export again.
4. **Requires a byte-identical tree.** The new repository's tree hash must equal `<ref>`'s tree hash. That rules out `export-ignore` and `export-subst` attributes, line-ending filters, changed modes and submodules.
5. **Runs OS-003's private scan** on the export: `uv run vs-repo-lint --root <dir> --site-dir <site> private` (VL-11, `packages/lint/README.md`). It needs both `site.env` and `private-words.txt` in the site folder (default `infra/site/` of this checkout). An export made by the owner without the owner's files proves nothing, so a missing file is a refusal unless `--allow-no-site` is given. A finding (exit 1) or an unsafe or malformed site file (exit 2) is a refusal. Only the scan's own output is shown, and it names the path, the line and the key, never a value.
6. **Writes one commit:** `KNOTS: initial public commit`, on branch `main` (with `--onto`, a commit on top of the published one: see below). The author is the `--author` value and is never taken from git config, because the owner's local identity is private. The committer is the same person, and the date is the export time in UTC (`+0000`). The commit is made with `git commit-tree` and `update-ref`, so it leaves no hooks (`git init --template=`), no reflog, and no `user` or `remote` section in the export's config. Every git call ignores the global and system git config, so neither the owner's excludes, attributes nor identity can change the result.
7. **Runs `make setup` and `make check` inside the export**, through `scripts/orchestration/guard.sh`. The guard is started from this checkout, so it takes this repository's lock (in git's common directory, shared by every worktree, the one the agents and the merge queue take), and it is never nested. The lock is per repository, not per machine: a guarded job in another clone does not wait for it. Both run in a stranger's environment: only `HOME`, `TMPDIR`, `GUARD_*` and `VIBESOAR_TEST_DATABASE_URL` pass through, `PATH` loses every entry inside this checkout and its virtual environment, the git config is empty, and `VIBESOAR_REQUIRE_DB=1` makes a missing database a failure rather than a skip. No `.env` and no secrets are copied: `make setup` writes the ones a stranger gets.
8. **Proves every tool resolves to the export** before the check runs: `git rev-parse --show-toplevel`, the uv environment, ruff's settings file, mypy's config file and pnpm's workspace root. Each is printed relative to the export. If one resolves outside the export, the check does not run.
9. **Proves setup and check change no tracked file.** Then it runs `git clean -ffdx` and restores the checkout, so the export holds exactly its one commit, without `.env`, `secrets/`, `.venv` or `node_modules`.

At the end it prints the commit id, the file count, the scan result, the setup and check results, and whether the tree is unchanged. Its own lines name no absolute path, and it never echoes the author or the database URL.

| Exit | Meaning                                                                                              |
| ---- | ---------------------------------------------------------------------------------------------------- |
| 0    | Exported, scanned, set up and checked                                                                |
| 1    | Refused before the commit; whatever it wrote is removed                                              |
| 2    | Usage error, such as no `--author` or one that does not read `<name> <email>`                        |
| 3    | Exported (the commit is kept), but setup, check or a root probe failed, or they changed a tracked file |

## Public updates: `--onto` (OS-012)

KNOTS is published, so a later export must not be a new root commit: pushing that would need a force push, which rewrites the public history and breaks every clone. With `--onto`, the export's one new commit has the published commit as its parent, and the push is an ordinary fast-forward.

```sh
git clone <public repository URL> var/public-clone          # the owner, once; later: git -C var/public-clone pull
scripts/release/export-public.sh var/public-export --author "<name> <email>" \
  --onto <published commit> --published var/public-clone [--since <private commit>] [--message-file <file>]
git -C var/public-export push <public repository URL> main  # the owner, after reading the change summary
```

- **Where the published commit comes from.** `--published` is a local folder holding a clone of the public repository, made and updated by the owner. A URL is refused. The script reads its `main` with `git ls-remote` and fetches it into the new export with `git fetch` from that path only, under `protocol.allow=never` and `protocol.file.allow=always`, so no network transport can run. The private repository never gets a remote, and neither does the export. The owner pushes later, naming the URL.
- **Refusals** (exit 1, nothing left behind):
  - `--published` is this private repository, or the published history holds a commit of this private repository (a clone of the private one, say);
  - `--onto` is not a commit of the published `main`;
  - the published `main` is not an ancestor of the new commit, because someone pushed after the `--onto` commit: a push would need force, so fetch the public repository and export onto its `main`;
  - `<ref>`'s tree is the published commit's tree, so there is nothing to publish;
  - the start of the change list is unknown (below);
  - the private scan finds anything in the tree or in the commit message.
- **The local record.** Every export, with or without `--onto`, appends one line to `var/release/public-exports.tsv` (git-ignored, mode 600): the public commit, the private commit it was exported from, and the time in UTC. The next export looks up its `--onto` commit there to know where the change list starts. A published commit that is not in the record is matched by its tree: the export's tree is byte-identical to the private commit's, so the first-parent commit of `<ref>` with the same tree is the start. This covers the first published commit, made before the record existed. When neither finds it, `--since <private commit>` names the start.
- **The commit message.** The subject is `KNOTS: public update`. The body lists the first-parent titles of `<since>..<ref>` (the merge queue's `[<ID>] <title>` lines and the progress commits), each once. Any 7 to 40 character hex word that holds a digit, or that names an object of the private repository, becomes `<commit>`, so no private commit id is published. `--message-file` replaces the titles with a text the owner writes, scrubbed the same way. The message is written into a scratch repository under `$TMPDIR` and runs through the same VL-11 scan. A finding names the line and the key, never the value, and refuses the export.
- **The change summary.** After the commit it prints the counts of files added, removed and changed between `--onto` and the new commit, then one line per path (`A`, `D`, `M` or `T`, then the path). It never prints contents. The same list goes to `var/release/public-export-<short id>.paths` (mode 600), so a reviewer can recheck exactly that delta.

Setup, check, the author, the stranger's environment and the exit codes are the same as for the first export.

## The database a stranger provides

`make check` needs a PostgreSQL server for its scratch databases. A stranger runs `make setup`, which writes `.env` from `.env.example`, and then `make db-up`, which starts PostgreSQL and Keycloak from their published images (no `make docker-build` first). That Postgres listens on `127.0.0.1:5432` with the example's credentials, and the tests fall back to `.env`'s `VIBESOAR_DATABASE_URL`. To use another server, export `VIBESOAR_TEST_DATABASE_URL` before running the script. It is passed through to the check and never printed. For the owner's run, take it from the root `.env`, as `scripts/orchestration/merge.sh` does:

```sh
export VIBESOAR_TEST_DATABASE_URL=$(grep '^VIBESOAR_DATABASE_URL=' .env | cut -d= -f2-)
```

## Tests

`scripts/release/tests/test_export_public.py` runs the script on a scratch repository. The scan is OS-003's real VL-11 rule, run on a scratch site folder with fictional values (mode 600); a recorder on PATH logs its arguments and passes them on. Stand-ins replace only the guard, and `uv` and `pnpm` for the root probes (`uv run` passes the scan through; the planted-value test uses the real `uv`). A logging `git` wrapper proves that no `push`, `fetch`, `remote` or `clone` ever runs. The tests cover:

- the export is one commit with no remote, no hooks, no reflog and no identity in its config;
- untracked, ignored and edited files are left out;
- a planted site value and a word of the deny list each stop the export without being printed, and a site file that others may read stops it with the scan's exit 2;
- a tracked file that `.gitignore` ignores is refused by its path;
- missing site files are refused unless `--allow-no-site` is given;
- an author is required;
- the location rules hold: an ignored folder is allowed, and tracked, unignored or `.git` folders are refused;
- every tool resolves to the export's own root;
- a check that fails or changes the tree gives exit 3, and the export is restored;
- `--onto`: two exports in a row give a two-commit history whose second commit has the first as its parent, and a plain `git push` to a scratch bare repository succeeds; the scan runs on the new tree and on the message; the message lists the titles once each with commit ids replaced, and `--message-file` is scrubbed too; a planted value in the tree or in a title stops the update without being printed; a published `main` that moved ahead, an `--onto` outside it, the private repository or a clone of it, an unknown start (unless `--since`) and an empty update are refused; a published commit missing from the record is found by its tree; every export is recorded with mode 600; the change summary and its paths file list the added, removed and changed paths, never their contents; the update options need `--onto` and `--published` together; a URL is refused before any transport runs, and every fetch is from the local path under `protocol.allow=never`.
