"""``openbao_bootstrap`` is not a workspace package: put ``infra/openbao`` on the path (mypy:
``MYPYPATH=infra/openbao``)."""

import sys
from pathlib import Path

OPENBAO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(OPENBAO))
