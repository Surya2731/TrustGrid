"""IDN-02: classifying the stored inventory."""

from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from helpers import make_settings
from trustgrid.db.repositories import IdentityRepository
from trustgrid.identity.service import ClassificationService
from trustgrid.schemas.identity import Identity, IdentityClass

Factory = sessionmaker[Session]


def add(
    session: Session,
    external_id: str,
    *,
    source: str = "ad",
    name: str | None = None,
    identity_class: IdentityClass | None = None,
    owner: str | None = None,
    **attributes: Any,
) -> str:
    identity = Identity(
        source=source,
        external_id=external_id,
        name=name or external_id,
        identity_class=identity_class,
        owner=owner,
        raw_attributes=attributes,
        synthetic=False,
    )
    IdentityRepository(session).add(identity)
    return identity.id


def run(session: Session, **settings: Any):  # noqa: ANN201
    result = ClassificationService(session, make_settings(**settings)).run()
    session.commit()
    return result


def stored(session: Session, identity_id: str) -> Identity:
    found = IdentityRepository(session).get(identity_id)
    assert found is not None
    return found


def test_idn_02_stored_identities_get_a_class_a_rule_and_a_reason(session_factory: Factory) -> None:
    with session_factory() as session:
        machine = add(session, "svc-backup")
        person = add(session, "jdoe", name="John Doe", Department="Sales", Title="AE")
        unknown = add(session, "zzz")
        result = run(session)
        assert (result.examined, result.changed) == (3, 3)
        assert result.by_class == {"machine": 1, "human": 1, "unclassified": 1}
        a, b, c = stored(session, machine), stored(session, person), stored(session, unknown)
        assert (a.identity_class, a.class_source, a.class_rule) == (
            IdentityClass.MACHINE,
            "rule",
            "machine.name_marker",
        )
        assert a.class_reason
        assert (b.identity_class, b.class_rule) == (IdentityClass.HUMAN, "human.employee_record")
        assert (c.identity_class, c.class_source, c.class_rule) == (
            None,
            "rule",
            "none.insufficient_evidence",
        )


def test_idn_02_a_second_run_changes_nothing(session_factory: Factory) -> None:
    with session_factory() as session:
        add(session, "svc-backup")
        add(session, "zzz")
        run(session)
        again = run(session)
        assert (again.examined, again.changed) == (2, 0)


def test_idn_02_a_class_stated_by_the_source_is_never_overwritten(session_factory: Factory) -> None:
    with session_factory() as session:
        stated = add(session, "svc-backup", identity_class=IdentityClass.HUMAN)  # odd, but stated
        result = run(session)
        assert result.examined == 0
        kept = stored(session, stated)
        assert (kept.identity_class, kept.class_source, kept.class_rule) == (
            IdentityClass.HUMAN,
            "source",
            None,
        )


def test_idn_02_a_rule_class_is_revised_when_the_evidence_changes(session_factory: Factory) -> None:
    with session_factory() as session:
        identity_id = add(session, "jdoe")
        run(session)
        assert stored(session, identity_id).identity_class is None
        identity = stored(session, identity_id)
        updated = identity.model_copy(update={"raw_attributes": {"interactive_logon": "false"}})
        IdentityRepository(session).update(updated)
        result = run(session)
        assert result.changed == 1
        assert stored(session, identity_id).identity_class is IdentityClass.MACHINE


def test_idn_02_a_later_sanctioned_import_clears_a_shadow_label(session_factory: Factory) -> None:
    settings = {"sanctioned_sources": ["ad"]}
    with session_factory() as session:
        cloud = add(session, "dana.lee@corp.example", source="cloud", name="Dana Lee")
        assert run(session, **settings).by_class == {"shadow": 1}
        assert stored(session, cloud).identity_class is IdentityClass.SHADOW
        add(session, "dana.lee@corp.example", source="ad", name="Dana Lee")
        result = run(session, **settings)
        assert result.changed == 2  # the new directory account, and the cloud one that was shadow
        assert stored(session, cloud).identity_class is IdentityClass.HUMAN


def test_idn_02_removing_the_sanctioned_account_makes_it_shadow_again(
    session_factory: Factory,
) -> None:
    settings = {"sanctioned_sources": ["ad"]}
    with session_factory() as session:
        cloud = add(session, "dana.lee@corp.example", source="cloud", name="Dana Lee")
        directory = add(session, "dana.lee@corp.example", source="ad", name="Dana Lee")
        run(session, **settings)
        assert stored(session, cloud).identity_class is IdentityClass.HUMAN
        IdentityRepository(session).delete(directory)
        run(session, **settings)
        assert stored(session, cloud).identity_class is IdentityClass.SHADOW


def test_idn_02_the_directory_email_attribute_can_match_a_cloud_login(
    session_factory: Factory,
) -> None:
    settings = {"sanctioned_sources": ["ad"]}
    with session_factory() as session:
        add(session, "e-1", source="ad", name="Dana Lee", userPrincipalName="Dana.Lee@Corp.Example")
        cloud = add(session, "dana.lee@corp.example", source="cloud", name="D. Lee")
        run(session, **settings)
        assert stored(session, cloud).identity_class is IdentityClass.HUMAN


def test_idn_02_no_sanctioned_list_means_no_shadow(session_factory: Factory) -> None:
    with session_factory() as session:
        cloud = add(session, "dana.lee@corp.example", source="cloud", name="Dana Lee")
        run(session)
        assert stored(session, cloud).identity_class is IdentityClass.HUMAN


def test_idn_02_classification_does_not_touch_the_updated_time(session_factory: Factory) -> None:
    with session_factory() as session:
        identity_id = add(session, "svc-backup")
        before = stored(session, identity_id).updated_at
        run(session)
        assert stored(session, identity_id).updated_at == before


def test_idn_02_a_large_inventory_is_classified_in_batches(session_factory: Factory) -> None:
    with session_factory() as session:
        for n in range(1200):
            add(session, f"svc-job-{n}" if n % 2 else f"user{n}")
        result = run(session)
        assert result.examined == 1200
        assert result.by_class == {"machine": 600, "unclassified": 600}


def test_idn_02_an_empty_inventory_is_fine(session_factory: Factory) -> None:
    with session_factory() as session:
        result = run(session)
        assert (result.examined, result.changed, result.by_class) == (0, 0, {})


def test_idn_02_generated_demo_identities_keep_their_stated_classes(
    session_factory: Factory,
) -> None:
    from trustgrid.datagen import generate, load_into_database

    with session_factory() as session:
        load_into_database(session, generate(seed=3, profile="small"))
        session.commit()
        assert run(session).examined == 0  # the generator states every class
