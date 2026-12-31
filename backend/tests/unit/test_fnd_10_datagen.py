"""FND-10: the seeded synthetic data generator."""

import json
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from trustgrid.datagen import PROFILES, SCENARIOS, Dataset, generate, load_into_database, main
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.schemas.event import Event, SourceType


def _dump(dataset: Dataset) -> str:
    return json.dumps(dataset.to_fixture(), sort_keys=True) + json.dumps(
        [i.model_dump(mode="json") for i in dataset.identities], sort_keys=True
    )


# FND-10-T01 -------------------------------------------------------------------------------------
def test_fnd_10_t01_same_seed_gives_identical_datasets() -> None:
    first = generate(seed=42, profile="small", scenario="SC-01")
    second = generate(seed=42, profile="small", scenario="SC-01")
    assert _dump(first) == _dump(second)


def test_fnd_10_t01_different_seed_gives_different_datasets() -> None:
    assert _dump(generate(seed=1, profile="small")) != _dump(generate(seed=2, profile="small"))


def test_fnd_10_t01_ids_are_unique_and_stable() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    event_ids = [e.id for e in dataset.events]
    assert len(set(event_ids)) == len(event_ids)
    identity_ids = [i.id for i in dataset.identities]
    assert len(set(identity_ids)) == len(identity_ids)


def test_fnd_10_t01_output_is_independent_of_the_wall_clock() -> None:
    dataset = generate(seed=42, profile="small")
    stamps = [e.ts for e in dataset.events]
    assert min(stamps).year == 2026
    assert max(stamps) - min(stamps) <= timedelta(days=7)


# FND-10-T02 -------------------------------------------------------------------------------------
def test_fnd_10_t02_sc01_contains_scripted_attack_events_at_known_times() -> None:
    first = generate(seed=42, profile="small", scenario="SC-01")
    second = generate(seed=7, profile="small", scenario="SC-01")

    def attack_times(dataset: Dataset) -> list[str]:
        return [e.ts.isoformat() for e in dataset.events if dataset.labels[e.id] == "attack"]

    assert attack_times(first)
    assert attack_times(first) == attack_times(second)  # the script does not depend on the seed


def test_fnd_10_t02_sc01_attack_events_follow_the_narrative() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    attack = [e for e in dataset.events if dataset.labels[e.id] == "attack"]
    assert {e.source_type for e in attack} <= {SourceType.SAAS_AUDIT, SourceType.IDP}
    # Two connectors of one compromised vendor, and the colleague tricked into a third. It was one
    # connector before PLT-04: DR-004 needs a consent, and DR-030 one that had been silent, which
    # the busy connector that DR-005 is about cannot be.
    assert {e.actor.name for e in attack} == {
        "salesengage-sync", "salesengage-legacy", "paula.quist@corp.example"
    }  # fmt: skip
    tenants = {e.target.id for e in attack if e.target and e.target.type == "tenant"}
    assert len(tenants) >= 3  # several downstream tenants were read
    assert dataset.expected["rules"] == ["DR-004", "DR-005", "DR-013", "DR-030"]
    assert set(dataset.expected["incident"]["affected_tenants"]) == tenants


def test_fnd_10_t02_attack_actor_exists_in_the_identity_inventory() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    # An identity provider gives an id of its own and the login as the name, so either may be known.
    actors = [e.actor for e in dataset.events if dataset.labels[e.id] == "attack"]
    known = {i.external_id for i in dataset.identities}
    assert all({a.id, a.name} & known for a in actors)


def test_fnd_10_t02_every_event_is_labelled_and_marked_synthetic() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    assert set(dataset.labels) == {e.id for e in dataset.events}
    assert set(dataset.labels.values()) <= {"attack", "benign"}
    assert all(e.synthetic for e in dataset.events)
    assert all(i.synthetic for i in dataset.identities)


def test_fnd_10_t02_events_are_in_time_order() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    stamps = [e.ts for e in dataset.events]
    assert stamps == sorted(stamps)


def test_fnd_10_t02_unknown_scenario_and_profile_are_rejected() -> None:
    with pytest.raises(ValueError, match="scenario"):
        generate(seed=1, scenario="SC-99")
    with pytest.raises(ValueError, match="profile"):
        generate(seed=1, profile="gigantic")


def test_fnd_10_t02_benign_baseline_has_no_attack_events() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-12")
    assert "attack" not in dataset.labels.values()
    assert dataset.expected["rules"] == []


def test_fnd_10_t02_no_scenario_is_pure_background() -> None:
    dataset = generate(seed=42, profile="small")
    assert dataset.scenario is None
    assert "attack" not in dataset.labels.values()


# FND-10-T03 -------------------------------------------------------------------------------------
def test_fnd_10_t03_medium_profile_volume_is_within_bounds() -> None:
    spec = PROFILES["medium"]
    dataset = generate(seed=42, profile="medium")
    assert spec.identities[0] <= len(dataset.identities) <= spec.identities[1]
    assert spec.events[0] <= len(dataset.events) <= spec.events[1]


@pytest.mark.parametrize("profile", ["small", "medium", "large"])
def test_fnd_10_t03_every_profile_respects_its_bounds(profile: str) -> None:
    spec = PROFILES[profile]
    dataset = generate(seed=3, profile=profile)
    assert spec.identities[0] <= len(dataset.identities) <= spec.identities[1]
    assert spec.events[0] <= len(dataset.events) <= spec.events[1]


def test_fnd_10_t03_profiles_get_bigger() -> None:
    sizes = [len(generate(seed=3, profile=p).events) for p in ("small", "medium", "large")]
    assert sizes == sorted(sizes)
    assert len(set(sizes)) == 3


def test_fnd_10_t03_identity_mix_covers_every_class() -> None:
    dataset = generate(seed=42, profile="medium")
    classes = {i.identity_class.value for i in dataset.identities if i.identity_class}
    assert classes == {"human", "machine", "ai_agent", "shadow"}


def test_fnd_10_t03_background_covers_many_sources() -> None:
    dataset = generate(seed=42, profile="medium")
    assert len({e.source_type for e in dataset.events}) >= 6


def test_fnd_10_t03_events_are_valid_common_events() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    for event in dataset.events:
        assert Event.model_validate(event.model_dump(mode="json")) == event


# FND-10-T04 -------------------------------------------------------------------------------------
@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_fnd_10_t04_benign_events_outnumber_attack_events(scenario: str) -> None:
    dataset = generate(seed=42, profile="small", scenario=scenario)
    attack = sum(1 for v in dataset.labels.values() if v == "attack")
    benign = sum(1 for v in dataset.labels.values() if v == "benign")
    assert benign >= PROFILES["small"].min_noise_ratio * attack


def test_fnd_10_t04_noise_is_mixed_into_the_attack_day() -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    attack_days = {e.ts.date() for e in dataset.events if dataset.labels[e.id] == "attack"}
    benign_that_day = [
        e for e in dataset.events if dataset.labels[e.id] == "benign" and e.ts.date() in attack_days
    ]
    assert len(benign_that_day) > 20


# Fixture file layout and loading ----------------------------------------------------------------
def test_fixture_layout_matches_the_specification() -> None:
    fixture = generate(seed=42, profile="small", scenario="SC-01").to_fixture()
    assert list(fixture) == ["scenario", "seed", "events", "labels", "expected"]
    assert fixture["scenario"] == "SC-01"
    assert fixture["seed"] == 42
    assert fixture["events"][0]["ts"].endswith("Z")


def test_load_into_database_stores_identities_and_events(
    session_factory: sessionmaker[Session],
) -> None:
    dataset = generate(seed=42, profile="small", scenario="SC-01")
    with session_factory() as session:
        load_into_database(session, dataset)
        session.commit()
    with session_factory() as session:
        assert IdentityRepository(session).count() == len(dataset.identities)
        assert EventRepository(session).count() == len(dataset.events)


def test_load_into_database_twice_is_refused(session_factory: sessionmaker[Session]) -> None:
    dataset = generate(seed=42, profile="small")
    with session_factory() as session:
        load_into_database(session, dataset)
        session.commit()
    with session_factory() as session, pytest.raises(Exception, match=r".+"):
        load_into_database(session, dataset)


# Command line -----------------------------------------------------------------------------------
def test_cli_writes_a_fixture_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "fixture.json"
    code = main(["--seed", "42", "--profile", "small", "--scenario", "SC-01", "--out", str(out)])
    assert code == 0
    written = json.loads(out.read_text())
    assert written["scenario"] == "SC-01"
    assert "events" in written
    summary = capsys.readouterr().out
    assert "seed 42" in summary
    assert "attack" in summary


def test_cli_loads_the_database(engine: Engine, tmp_path: Path) -> None:
    db_file = tmp_path / "seed.db"
    url = f"sqlite:///{db_file}"
    from trustgrid.db.base import Base
    from trustgrid.db.session import create_db_engine

    file_engine = create_db_engine(url)
    Base.metadata.create_all(file_engine)
    file_engine.dispose()
    assert main(["--seed", "42", "--profile", "small", "--load", "--db-url", url]) == 0
    check = create_db_engine(url)
    with Session(check) as session:
        assert IdentityRepository(session).count() > 0
        assert EventRepository(session).count() > 0
    check.dispose()


def test_cli_rejects_a_bad_scenario(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--scenario", "SC-99"]) == 2
    assert "scenario" in capsys.readouterr().err
