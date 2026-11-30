"""Security review LR-1: a canary name is never proof. A signal is ``testing`` only when a
canary run registered it and every entity is one that run declared; a look-alike without
a registration is a real signal flagged ``canary_impersonation``."""

import pytest

from vibesoar_policy.testing import (
    INTEGRITY_REASONS,
    CanaryRegistration,
    SignalTrust,
    canary_lookalike,
    classify_signal,
    in_canary_namespace,
    may_run_real_action,
    signal_is_testing,
)

SIGNAL = "5b0c1f4e-8d7a-4c3b-9e2f-0a1b2c3d4e5f"
OTHER = "6c1d2e3f-9a8b-4d4c-8f3a-1b2c3d4e5f60"
XDR = frozenset({"device:canary-xdr-01", "user:canary-xdr", "ip:198.51.100.250"})
RUN = CanaryRegistration("run-1", frozenset({SIGNAL}), XDR)


def test_lr1_a_renamed_host_is_a_real_alert_flagged_as_impersonation() -> None:
    """The reviewer's PoC: a SYSTEM-context Defender alert on a laptop renamed
    ``CANARY-WS-07`` gave ``entityRefs=["device:canary-ws-07"]`` and became testing. It
    still looks like a canary, but it is real."""
    refs = ["device:canary-ws-07"]
    assert canary_lookalike(refs[0])
    assert classify_signal(SIGNAL, refs, None) is SignalTrust.CANARY_IMPERSONATION
    assert not signal_is_testing(SIGNAL, refs, None)
    assert may_run_real_action(signal_testing=signal_is_testing(SIGNAL, refs, None))


def test_a_declared_canary_entity_without_registration_is_real() -> None:
    """The attacker read definitions.yaml and named the host exactly like the canary. A
    registration for another signal id still does not make it this one."""
    refs = sorted(XDR)
    assert classify_signal(SIGNAL, refs, None) is SignalTrust.CANARY_IMPERSONATION
    other = CanaryRegistration("run-2", frozenset({OTHER}), XDR)
    assert classify_signal(SIGNAL, refs, other) is SignalTrust.CANARY_IMPERSONATION


def test_a_registered_signal_with_its_declared_entities_is_testing() -> None:
    assert classify_signal(SIGNAL, sorted(XDR), RUN) is SignalTrust.TESTING
    assert classify_signal(SIGNAL, ["device:canary-xdr-01"], RUN) is SignalTrust.TESTING


@pytest.mark.parametrize(
    "refs",
    [
        [],
        ["device:canary-xdr-01", "user:rkeller"],
        ["device:canary-xdr-01", "device:canary-ws-07"],
        ["device:canary-xdr-01", "ip:198.51.100.251"],
    ],
)
def test_a_registered_signal_with_other_entities_is_real(refs: list[str]) -> None:
    """Among the other entities: a look-alike that is not declared, and a reserved address
    that is not this run's."""
    assert classify_signal(SIGNAL, refs, RUN) is SignalTrust.REAL


def test_a_real_alert_is_real() -> None:
    assert classify_signal(SIGNAL, ["device:laptop-zh-0412"], None) is SignalTrust.REAL
    assert classify_signal(SIGNAL, [], None) is SignalTrust.REAL


def test_a_declared_entity_must_also_have_the_reserved_format() -> None:
    assert not in_canary_namespace("device:laptop-zh-0412", {"device:laptop-zh-0412"})
    run = CanaryRegistration("run-3", frozenset({SIGNAL}), frozenset({"device:laptop-zh-0412"}))
    assert classify_signal(SIGNAL, ["device:laptop-zh-0412"], run) is SignalTrust.REAL


def test_integrity_reasons_are_closed() -> None:
    assert frozenset({"canary_impersonation"}) == INTEGRITY_REASONS
