"""IDN-04-T04: org-level summary over seeded identities, checked against the planted truth."""

from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session, sessionmaker

from trustgrid.datagen.generator import END, generate, make_grants, make_identities
from trustgrid.datagen.loader import load_into_database
from trustgrid.db.repositories import GrantRepository, IdentityRepository
from trustgrid.identity.permission_summary import summarize
from trustgrid.identity.permissions import analyze

Factory = sessionmaker[Session]


def test_idn_04_t04_the_org_summary_matches_the_planted_truth_for_1000_identities(
    session_factory: Factory,
) -> None:
    identities = make_identities(7, 1000)
    plan = make_grants(7, identities)
    with session_factory() as session:
        IdentityRepository(session).add_many(identities)
        GrantRepository(session).add_many(plan.grants)
        session.commit()
        result = summarize(
            GrantRepository(session).all_with_class(),
            IdentityRepository(session).count(),
            END,
            90,
        )
    kinds = Counter(plan.archetype.values())
    expected_excessive = sum(1 for rules in plan.expected.values() if rules)
    with_grants = sum(1 for i in identities if plan.archetype[i.id] != "none")
    assert result.identities == 1000
    assert result.with_grants == with_grants
    assert result.excessive == expected_excessive
    assert result.percent_excessive == round(100 * expected_excessive / with_grants, 1)
    assert 0 < result.excessive < result.with_grants  # a real mix, not all or nothing
    every_kind = {"none", "least", "typical", "wildcard_all", "wildcard_service"}
    assert set(kinds) == every_kind | {"unbounded", "unknown_usage"}
    assert result.by_severity["critical"] == kinds["wildcard_all"]
    assert result.grants["total"] == len(plan.grants)


def test_idn_04_every_identity_gets_exactly_the_planted_findings() -> None:
    identities = make_identities(11, 400)
    plan = make_grants(11, identities)
    by_identity: dict[str, list] = {}
    for grant in plan.grants:
        by_identity.setdefault(grant.identity_id, []).append(grant)
    for identity in identities:
        found = {f.rule for f in analyze(by_identity.get(identity.id, []), END, 90).findings}
        assert found == set(plan.expected[identity.id]), (identity.id, plan.archetype[identity.id])


def test_idn_04_seeded_grants_are_deterministic_and_do_not_disturb_the_rest() -> None:
    a, b = make_identities(5, 60), make_identities(5, 60)
    assert a == b
    assert make_grants(5, a).grants == make_grants(5, b).grants
    assert make_grants(5, a).grants != make_grants(6, a).grants


def test_idn_04_generated_grants_belong_to_generated_identities_and_are_marked_synthetic() -> None:
    dataset = generate(seed=42, profile="small")
    ids = {i.id for i in dataset.identities}
    assert dataset.grants
    assert all(g.identity_id in ids and g.synthetic for g in dataset.grants)
    assert all(g.last_used is None or g.last_used <= END for g in dataset.grants)
    assert all(
        g.last_used is None or g.last_used > END - timedelta(days=400) for g in dataset.grants
    )
    assert END.tzinfo is UTC
    assert datetime(2026, 3, 1, tzinfo=UTC) < END


def test_idn_04_loading_a_dataset_stores_its_grants(session_factory: Factory) -> None:
    dataset = generate(seed=42, profile="small")
    with session_factory() as session:
        load_into_database(session, dataset)
        session.commit()
        assert GrantRepository(session).count() == len(dataset.grants) > 0
