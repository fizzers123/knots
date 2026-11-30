# KNOTS open-source wave: progress

The plan is [OPENSOURCE_BACKLOG.md](OPENSOURCE_BACKLOG.md). One row per issue; notes below.

| Issue | Wave | Branch | Status | Merge commit | Notes |
|---|---|---|---|---|---|
| OS-001 Apache-2.0, and the files an open-source project needs | OS | vs-os001-licence | merged | 1b87cdec | from main e26c8429 |
| OS-002 One untracked site file holds every private value | OS | vs-os002-site-file | merged | 6b493655 | from main e26c8429; design stop |
| OS-003 A scan refuses private values in tracked files, and finds none | OS | vs-os003-private-scan | merged | c3262135 | after OS-002 |
| OS-004 The vibe-coding kit is complete, public and documented | OS | vs-os004-vibe-kit | merged | 26926f8a | from main e26c8429; design stop |
| OS-005 Finished waves move to docs/history | OS | vs-os005-history | merged | 90d89b14 | last, while the merge queue is idle |
| OS-006 A public export with a fresh history, never pushed | OS | vs-os006-export | merged | fc47b193 | from main ee1c9392; design stop; built against OS-003's scan interface |
| OS-007 A tracked deploy script for the two-host setup | OS | vs-os007-deploy-script | not started |  | after OS-002; option B of its design |
| OS-008 A last independent check of the export for leaks and inconsistencies | OS | (review, no branch) | in progress |  | after OS-006; independent reviewers; before any push; the owner's final go |
| OS-009 The review's leak findings are fixed | OS | vs-os009-review-leaks | merged | 6c46a486 | from OS-008 R1 and R2 |
| OS-010 The review's consistency findings are fixed | OS | vs-os010-review-consistency | merged | 0e8e1379 | from OS-008 R3 |
| OS-011 The owner's answers on the review | OS | vs-os011-owner-answers | merged | 5ff61377 | from OS-008; by the orchestrator |

## Notes

- 2026-11-28: the owner's decisions are in `OPENSOURCE_BACKLOG.md`. The public host is `github.com/fizzers123/knots`.
- 2026-11-29: OS-008's three independent reviews of the export f06928ed (values; hidden places, people and places; consistency) led to OS-009, OS-010 and OS-011. The owner answered the accept candidates: keep the credit of the talk behind the lint rules; the workstation's performance figures stay, without the exact CPU model and kernel build; no demo date; no OpenCTI on the test host; no GitHub workflow for now; conduct reports go to a private address in `CODE_OF_CONDUCT.md`.
- 2026-11-29: OS-001's placeholder contacts are replaced: `SECURITY.md` uses GitHub's private vulnerability reporting, `CODE_OF_CONDUCT.md` the owner's conduct address.
- 2026-11-29: the owner gave the go to publish once the fixes are merged, a fresh export passes its full `make check` from a clean clone, and the orchestrator's recheck of the changes since f06928ed is clean. This file is part of that export, so its own rows still show OS-008 in progress; the published commit is the export. The owner then runs an independent verification of the published repository.
