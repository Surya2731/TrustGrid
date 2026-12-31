"""FND-15: a session scoped to an organization can only see and change that organization's rows."""

from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy.orm import Session

from helpers import make_settings
from trustgrid.db.base import Base
from trustgrid.db.models import IdentityRecord, ImportRecord, OrganizationRecord
from trustgrid.db.repositories import (
    EventRepository,
    GrantRepository,
    IdentityRepository,
    ImportRepository,
    PurgeRepository,
)
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.db.tenancy import current_organization, scope_session
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.imports import ImportReport
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.permission import PermissionGrant

A, B = "org-a", "org-b"


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_db_engine(make_settings().db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    with factory() as db:
        now = datetime.now(UTC)
        for org in (A, B):
            db.add(
                OrganizationRecord(id=org, name=org, active=True, created_at=now, updated_at=now)
            )
        db.commit()
        yield db


def seed(db: Session, org: str, *names: str, source: str = "ad") -> list[str]:
    scope_session(db, org)
    ids = []
    for name in names:
        identity = Identity(source=source, external_id=name, name=name.title(), synthetic=False)
        IdentityRepository(db).add(identity)
        ids.append(identity.id)
    db.commit()
    scope_session(db, None)
    return ids


def test_fnd_15_a_default_organization_exists_on_a_fresh_schema(session: Session) -> None:
    assert session.get(OrganizationRecord, DEFAULT_ORGANIZATION_ID) is not None


def test_fnd_15_new_rows_belong_to_the_scoped_organization(session: Session) -> None:
    seed(session, A, "alice")
    assert session.query(IdentityRecord.organization_id).scalar() == A


def test_fnd_15_without_a_scope_rows_go_to_the_default_organization(session: Session) -> None:
    IdentityRepository(session).add(
        Identity(source="ad", external_id="x", name="X", synthetic=False)
    )
    session.commit()
    assert session.query(IdentityRecord.organization_id).scalar() == DEFAULT_ORGANIZATION_ID


def test_fnd_15_reads_see_only_the_scoped_organization(session: Session) -> None:
    seed(session, A, "alice", "bob")
    seed(session, B, "carol")

    assert IdentityRepository(session).count() == 3  # no scope: everything (platform staff)
    scope_session(session, A)
    assert IdentityRepository(session).count() == 2
    scope_session(session, B)
    assert IdentityRepository(session).count() == 1
    assert current_organization(session) == B


def test_fnd_15_an_object_of_another_organization_cannot_be_fetched(session: Session) -> None:
    (alice,) = seed(session, A, "alice")
    (carol,) = seed(session, B, "carol")
    session.expunge_all()

    scope_session(session, A)
    assert IdentityRepository(session).get(carol) is None
    assert IdentityRepository(session).get(alice) is not None
    assert session.get(IdentityRecord, carol) is None


def test_fnd_15_the_same_login_in_two_organizations_stays_separate(session: Session) -> None:
    seed(session, A, "alice")
    seed(session, B, "alice")
    scope_session(session, A)
    assert len(IdentityRepository(session).ids_by_key({"ad"})) == 1
    scope_session(session, B)
    assert len(IdentityRepository(session).ids_by_key({"ad"})) == 1
    scope_session(session, None)
    assert session.query(IdentityRecord).count() == 2


def test_fnd_15_search_and_counts_by_class_are_scoped(session: Session) -> None:
    seed(session, A, "alice", "alex")
    seed(session, B, "alina")
    scope_session(session, A)
    found, total = IdentityRepository(session).search(text="ali")
    assert total == 1
    assert [i.external_id for i in found] == ["alice"]


def test_fnd_15_the_rows_of_other_organizations_survive_a_purge(session: Session) -> None:
    seed(session, A, "alice", "alex")
    seed(session, B, "carol")
    scope_session(session, A)

    deleted = PurgeRepository(session).delete_dataset("real", "ad")
    session.commit()

    assert deleted[0] == 2
    scope_session(session, None)
    assert [r.external_id for r in session.query(IdentityRecord)] == ["carol"]


def test_fnd_15_updates_by_id_work_inside_a_scope(session: Session) -> None:
    (alice,) = seed(session, A, "alice")
    scope_session(session, A)
    found = IdentityRepository(session).get(alice)
    assert found is not None
    IdentityRepository(session).update_many([found.model_copy(update={"name": "Changed"})])
    session.commit()
    session.expunge_all()
    assert IdentityRepository(session).get(alice).name == "Changed"  # type: ignore[union-attr]


def test_fnd_15_imports_and_events_are_scoped_too(session: Session) -> None:
    report = ImportReport(
        id="imp-a", import_type="identities", format="csv", source_format="generic", source=None,
        status="completed", filename=None, file_sha256="x", size_bytes=1, rows_total=1, created=1,
        updated=0, unchanged=0, failed=0, neutralized_cells=0, strict=False, synthetic=False,
        errors=[], errors_truncated=False, created_by="u", created_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
    )  # fmt: skip
    scope_session(session, A)
    ImportRepository(session).add(report)
    EventRepository(session).add(
        Event(
            ts=datetime.now(UTC),
            source_type=SourceType.IDP,
            source_id="s",
            surface=Surface.IDENTITY,
            actor=Actor(id="a", type=ActorType.HUMAN, name="A"),
            action="login",
            outcome=Outcome.SUCCESS,
            synthetic=True,
        )
    )
    session.commit()

    scope_session(session, B)
    assert ImportRepository(session).get("imp-a") is None
    assert EventRepository(session).count() == 0
    scope_session(session, A)
    assert ImportRepository(session).get("imp-a") is not None
    assert EventRepository(session).count() == 1
    assert session.query(ImportRecord.organization_id).scalar() == A


def test_fnd_15_child_rows_of_other_organizations_are_hidden(session: Session) -> None:
    (alice,) = seed(session, A, "alice")
    (carol,) = seed(session, B, "carol")
    scope_session(session, A)
    GrantRepository(session).add_many([PermissionGrant(identity_id=alice, permission="s3:Get")])
    scope_session(session, B)
    GrantRepository(session).add_many([PermissionGrant(identity_id=carol, permission="s3:Put")])
    session.commit()

    scope_session(session, A)
    assert GrantRepository(session).count() == 1
    assert [g.permission for g in GrantRepository(session).for_identity(carol)] == []
    scope_session(session, None)
    assert GrantRepository(session).count() == 2
