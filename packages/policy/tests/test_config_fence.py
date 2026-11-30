"""The fence of the domains that are down in a job (AN-049): outside a fence nothing
changes, inside it a reader of a fenced domain raises, and the fence never leaks."""

import asyncio

import pytest

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.fence import ConfigDomainUnavailableError, check, down, fenced
from vibesoar_policy.config.insider.active import active_insider, use_insider
from vibesoar_policy.config.insider.compiler import compile_baseline as insider_baseline
from vibesoar_policy.config.sla.active import active_sla, use_sla
from vibesoar_policy.config.sla.compiler import compile_baseline as sla_baseline


def test_outside_a_fence_nothing_is_down() -> None:
    assert down() == frozenset()
    for domain in ConfigDomainId:
        check(domain)
    assert active_sla() is None
    assert active_insider() is None


def test_a_fenced_domain_raises_and_the_others_read() -> None:
    with fenced([ConfigDomainId.SLA]) as value:
        assert value == {ConfigDomainId.SLA}
        with pytest.raises(ConfigDomainUnavailableError) as raised:
            active_sla()
        assert raised.value.domain is ConfigDomainId.SLA
        assert active_insider() is None
    assert active_sla() is None, "the fence ends with its block"


def test_a_bound_version_reads_while_its_domain_is_not_fenced() -> None:
    sla = sla_baseline()
    insider = insider_baseline()
    with use_sla(sla), use_insider(insider), fenced([ConfigDomainId.INSIDER]):
        assert active_sla() is sla
        with pytest.raises(ConfigDomainUnavailableError):
            active_insider()


async def test_a_fence_never_reaches_a_concurrent_task() -> None:
    seen: list[frozenset[ConfigDomainId]] = []
    entered = asyncio.Event()

    async def fenced_job() -> None:
        with fenced([ConfigDomainId.SLA]):
            entered.set()
            await asyncio.sleep(0)

    async def other_job() -> None:
        await entered.wait()
        seen.append(down())

    await asyncio.gather(fenced_job(), other_job())
    assert seen == [frozenset()]
