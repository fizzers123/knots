"""NB-025: a KNOTS release's deployer is the first pair of eyes. A version the release
proposes (origin ``upgrade``, author ``knots``) has no personal author who is a platform
admin; its deployer to TEST, a platform admin, takes that place, and the promoter is a
second platform admin, neither the deployer, a contributor nor the author. A personal
commit keeps NB-002's rule (``author_not_admin``)."""

from dataclasses import replace

import pytest
from test_notebooks import ADMIN1, ADMIN2, ADMIN3, facts, gate, person, promote

from vibesoar_contracts.enums import Role
from vibesoar_contracts.notebooks import NotebookGateCheckName, NotebookGateRefusal, NotebookKind
from vibesoar_policy.model import Actor
from vibesoar_policy.notebooks import NotebookVersionFacts

K = NotebookKind
N = NotebookGateCheckName
G = NotebookGateRefusal
REQUEST_KINDS = (K.BRONZE_INTAKE, K.BRONZE_REQUESTS, K.ACT)
ANALYST = person("rkeller", Role.ANALYST_L2)


def release(
    kind: NotebookKind, *, deployer: str | None = "admin1", deployer_admin: bool = True
) -> NotebookVersionFacts:
    """``facts(kind)`` as the KNOTS release proposed it and ``deployer`` deployed it."""
    f = facts(kind)
    assert f.connector is not None
    flow = replace(
        f.flow,
        author_id="knots",
        author_is_platform_admin=False,
        contributor_ids=frozenset({"knots"}),
        contributors_are_admins=False,
        deployed_by=deployer,
    )
    connector = replace(
        f.connector, author_id="knots", contributor_ids=frozenset({"knots"}), deployed_by=deployer
    )
    return replace(
        f,
        flow=flow,
        connector=connector,
        release=True,
        deployer_is_platform_admin=deployer_admin,
    )


def refusals(subject: Actor, f: NotebookVersionFacts) -> set[NotebookGateRefusal]:
    """The refusals of the preview, which equal those of the promotion."""
    preview = gate(subject, f)
    promoted = gate(subject, f, promote(f))
    assert preview.refusals == promoted.refusals
    return set(promoted.refusals)


@pytest.mark.parametrize("kind", REQUEST_KINDS)
def test_a_release_deployed_by_admin1_is_promoted_by_admin2(kind: NotebookKind) -> None:
    f = release(kind)
    assert refusals(ADMIN2, f) == set()
    assert gate(ADMIN2, f, promote(f)).check(N.FOUR_EYES).passed


@pytest.mark.parametrize("kind", REQUEST_KINDS)
def test_admin1_never_deploys_and_promotes_a_release(kind: NotebookKind) -> None:
    assert refusals(ADMIN1, release(kind)) == {G.OWN_DEPLOYMENT}


@pytest.mark.parametrize("kind", REQUEST_KINDS)
def test_a_release_whose_deployer_is_no_platform_admin_is_refused(kind: NotebookKind) -> None:
    f = release(kind, deployer="rkeller", deployer_admin=False)
    assert refusals(ADMIN2, f) == {G.AUTHOR_NOT_ADMIN}
    undeployed = release(kind, deployer=None, deployer_admin=False)
    assert not gate(ADMIN2, undeployed, promote(undeployed)).check(N.FOUR_EYES).passed


@pytest.mark.parametrize("kind", REQUEST_KINDS)
def test_the_release_rule_keeps_the_other_four_eyes(kind: NotebookKind) -> None:
    """The promoter is a platform admin, never the author or a contributor."""
    f = release(kind)
    contributed = replace(
        f,
        flow=replace(f.flow, contributor_ids=frozenset({"knots", "admin3"})),
        connector=(
            None
            if f.connector is None
            else replace(f.connector, contributor_ids=frozenset({"knots", "admin3"}))
        ),
    )
    assert G.OWN_CONTRIBUTION in refusals(ADMIN3, contributed)
    assert refusals(ANALYST, f) >= {G.PROMOTER_NOT_ADMIN}
    knots = person("knots", Role.PLATFORM_ADMIN)
    assert G.OWN_COMMIT in refusals(knots, f)


@pytest.mark.parametrize("kind", REQUEST_KINDS)
def test_a_personal_commit_by_a_non_admin_is_still_refused(kind: NotebookKind) -> None:
    """Without ``release`` the author must be a platform admin, whoever deployed."""
    f = facts(kind)
    assert f.connector is not None
    personal = replace(
        f,
        flow=replace(
            f.flow,
            author_id="rkeller",
            author_is_platform_admin=False,
            contributor_ids=frozenset({"rkeller"}),
            contributors_are_admins=False,
        ),
        connector=replace(f.connector, author_id="rkeller", contributor_ids=frozenset({"rkeller"})),
        deployer_is_platform_admin=True,
    )
    assert refusals(ADMIN2, personal) == {G.AUTHOR_NOT_ADMIN}


@pytest.mark.parametrize("kind", [K.SILVER, K.GOLD, K.DECIDE, K.ENRICH])
def test_a_flow_kind_never_reads_the_release_fact(kind: NotebookKind) -> None:
    f = facts(kind)
    knots = replace(
        f,
        flow=replace(f.flow, author_id="knots", author_is_platform_admin=False),
        release=True,
        deployer_is_platform_admin=True,
    )
    assert G.AUTHOR_NOT_ADMIN in refusals(ADMIN2, knots)
