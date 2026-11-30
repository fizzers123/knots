# History: the finished waves

KNOTS was built in waves. Each wave has a backlog (the owner's decisions, the rules and the issues), and most also have a progress file (one row per issue) and a summary. A wave keeps these files at the repository root while it runs. When it ends, they move here unchanged, one folder per wave. Only their links were updated, so that they still resolve. A row that was stale when its wave ended is still stale here. How a wave is run is explained in [docs/vibe-coding.md](../vibe-coding.md).

The waves in the order they ran:

1. [vibesoar/](vibesoar/): 2026-10-29 to 2026-10-30. The first demo, VibeSOAR: a ticket system with an entity graph, an audit trail and simulated connectors, built in Waves 0 to 4. Its progress and summary are `vibesoar/PROGRESS.md` and `vibesoar/SUMMARY.md`, without a wave prefix.
2. [knots/](knots/): 2026-10-30 to 2026-10-31. The demo becomes KNOTS, a unified security management platform for a bank, with notebook flows and an inventory.
3. [live/](live/): 2026-10-31 to 2026-11-01. A live demo world over HTTP, and continuous testing of flows and automations with canaries.
4. [simple/](simple/): 2026-10-31 to 2026-11-01, in the LIVE run. Every capability gets a simple version whose logic lives in decision flows. Its run state is in `live/LIVE_PROGRESS.md`.
5. [gaps/](gaps/): 2026-11-01. Closes the open gaps of the LIVE final run, adds the first homelab deployment, and writes the designs for CONFIG, CONNECTORS and LAYERS.
6. [build-run/](build-run/): 2026-11-02 to 2026-11-04. The BUILD run, which built the next three waves. Its plan, progress and summary cover all three.
7. [config/](config/): 2026-11-02 to 2026-11-04, in the BUILD run. Configuration as versioned content, RBAC first.
8. [connectors/](connectors/): 2026-11-02 to 2026-11-03, in the BUILD run. Connectors and actions as versioned content.
9. [layers/](layers/): 2026-11-02 to 2026-11-04, in the BUILD run. Flows as Bronze, Silver and Gold, with an optional lakehouse backend.
10. [redesign/](redesign/): from 2026-11-05. The Workstation style, and navigation by topic. It has no summary.
11. [notebooks/](notebooks/): 2026-11-05 to 2026-11-11. Every capability becomes a data product built by Bronze, Silver and Gold notebooks. The folder also holds the hand-off on removing the legacy folders, which NB-090 and the promotion wave build on.
12. [attachments/](attachments/): 2026-11-06, in the NOTEBOOKS run. Screenshots and files in comments. Its run state is in `notebooks/NOTEBOOKS_PROGRESS.md`.
13. [features/](features/): 2026-11-12 to 2026-11-16. The SOC's daily work, owner teams, configuration and secrets.

Still at the root:

- `PROMOTION_BACKLOG.md`: PROMOTION is planned, not run. Its redesign comes later, so it has no progress file.
- `ANALYST_BACKLOG.md`, `ANALYST_PROGRESS.md`, `ANALYST_SUMMARY.md`: the ANALYST wave is running. It covers personal-data breaches, insider risk cases, and CTI over STIX and TAXII.
- `OPENSOURCE_BACKLOG.md`, `OPENSOURCE_PROGRESS.md`: the OPENSOURCE wave is running. It prepares the open-source release.

`packages/knots-sdk/tests/lint/test_history.py` keeps this layout:

- only the waves it lists in `ROOT_WAVES` keep files at the root;
- nothing outside this folder names a history file where it used to be;
- every link to a history file resolves;
- this list has a line for every folder.
