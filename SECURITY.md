# Security policy

KNOTS is a security platform, so we take reports about its own security seriously, and we ask you to make them privately.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting: <https://github.com/fizzers123/knots/security/advisories/new>.

Do not open a public issue, pull request or discussion for a vulnerability. Include:

- what is affected (component, file or endpoint, and the commit);
- how to reproduce it, as small as possible;
- what an attacker gains, in your view.

Do not include real personal or customer data in a report; use the demo data, which is fictional.

## Scope

In scope: the code in this repository (the API, the worker, the web app, the packages, the container images and the deployment files) and the security requirements it claims to meet (NFR-01 to NFR-16 in [CLAUDE.md](CLAUDE.md), the threat model in [docs/threat-model.md](docs/threat-model.md)).

Out of scope: the third-party products KNOTS integrates with, and the demo's deliberate shortcuts in a local setup (for example the generated development secrets, or plain HTTP on `127.0.0.1`). Report a vulnerability in a dependency to its maintainers, and tell us too if KNOTS is affected.

## Supported versions

KNOTS is a demo without releases. Fixes go to the `main` branch only.
