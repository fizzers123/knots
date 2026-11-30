"""``forceLoginOrgUUID`` for the editor's managed settings (NB-075, ADR 0022 E5).

``python3 -I -m knots_claude.organisation <uuid>[,<uuid>...] <out.json>`` writes the
drop-in ``/etc/claude-code/managed-settings.d/50-organisation.json`` of the image when
the bank configures its Claude organisation (``KNOTS_EDITOR_CLAUDE_ORG_UUID`` at build
time). Claude Code then refuses a claude.ai login of any other organisation, so private
accounts do not work. Without it (the demo homelab) the organisation stays open and no
drop-in is written. Standard library only: it runs in the build.
"""

import json
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path


def settings(value: str) -> dict[str, str | list[str]]:
    """The drop-in for one organisation or a comma-separated list; refuses anything that
    is not a UUID (an empty list would lock everyone out, a typo would let nobody in)."""
    ids = [part.strip() for part in value.split(",")]
    if not ids or any(not part for part in ids):
        msg = "one or more organisation UUIDs, separated by commas"
        raise ValueError(msg)
    canonical = [str(uuid.UUID(part)) for part in ids]
    if any(c != part for c, part in zip(canonical, ids, strict=True)):
        msg = "an organisation UUID in its canonical form (8-4-4-4-12)"
        raise ValueError(msg)
    return {"forceLoginOrgUUID": canonical[0] if len(canonical) == 1 else canonical}


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        sys.stderr.write("usage: knots_claude.organisation <uuid>[,<uuid>...] <out.json>\n")
        return 2
    try:
        body = settings(args[0])
    except ValueError as error:
        sys.stderr.write(f"knots_claude.organisation: {error}\n")
        return 2
    Path(args[1]).write_text(json.dumps(body, indent=2) + "\n")
    return 0


if __name__ == "__main__":  # pragma: no cover - the script entry point, tests call main()
    raise SystemExit(main())
