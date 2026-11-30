"""``VIBESOAR_GOLD_*``: the Gold runtime's limits (NB-034).

The Gold runtime has no switch of its own: Gold kernels run where the kernel host runs
(``VIBESOAR_CONNECTOR_SOURCE=notebooks*``, ND17) and only for a capability with a PROD
``gold.ipynb``, which none has before wave J4. Consumers read Gold only with the
capability's switch on ``gold`` (``capability_switches``, ND11); ``legacy`` is the default
and the rollback.

- ``debounce_ms`` 200 (``VIBESOAR_GOLD_DEBOUNCE_MS``, the backlog's value): at most one
  Gold tick per capability in this window. A change while the capability is idle ticks at
  once; changes within the window after a tick are taken together by one more tick at the
  window's end, so a burst of Silver commits costs one tick, never one per commit;
- ``tick_timeout_seconds`` 5: a Gold tick on the 5 s path. A missed tick is the host's
  (two in a row restart the kernel, NB-014);
- ``max_input_records`` 50,000: the records one tick may read of one input. Beyond it the
  read is refused (``input_too_large``) and the tick writes nothing: the capability keeps
  its last Gold state (NFR-12);
- ``poll_seconds`` 1: how often the runtime looks at the leases it holds (a Gold kernel
  that moved here gets one catch-up tick);
- ``chunk_records`` 5,000 (``VIBESOAR_GOLD_CHUNK_RECORDS``, NB-035): what an input that
  reads ``changes`` takes per source and tick, in its bootstrap and when it catches up
  (half the tick's emit budget of 10,000, ``knots.protocol.TICK_BUDGETS``). A tick that
  took a full chunk ticks again at once, after the debounce;
- ``equivalence_wait_seconds`` 120 (``VIBESOAR_GOLD_EQUIVALENCE_WAIT_SECONDS``, AN-043):
  how long an equivalence run of the PROD version waits for the stored Gold to be that
  version's (``gold_commit_marks``: its version, its hash, ``caught_up_at`` set) before it
  fails with ``gold_not_current``. Right after a promotion the Gold runtime still has to
  load the version, start its kernel and commit; seconds on the demo world.
"""

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]
"""System scope sessions (``vibesoar_db.rls.system_sessions``): each transaction of the
Gold runtime is the kernel host's (NB-013)."""


class GoldSettings(BaseSettings):
    """``VIBESOAR_GOLD_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_GOLD_", env_file=".env", extra="ignore", frozen=True
    )

    debounce_ms: int = Field(default=200, ge=0, le=60_000)
    tick_timeout_seconds: float = Field(default=5.0, gt=0, le=120)
    max_input_records: int = Field(default=50_000, ge=1, le=1_000_000)
    poll_seconds: float = Field(default=1.0, gt=0, le=60)
    chunk_records: int = Field(default=5000, ge=1, le=5000)
    equivalence_wait_seconds: float = Field(default=120.0, ge=0, le=3600)

    @property
    def debounce_seconds(self) -> float:
        return self.debounce_ms / 1000.0
