"""The demo has one member of staff who signs in through a provider (FND-16)."""

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from trustgrid.auth.passwords import verify_password
from trustgrid.datagen.demo import DEMO_PASSWORD, DEMO_SSO, DEMO_STAFF, load_demo_staff
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.base import Base


def test_one_demo_analyst_is_linked_and_has_no_published_password() -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        load_demo_staff(session)
        email, role = DEMO_SSO
        user = UserRepository(session).get_by_email(email)
        assert user is not None
        assert (user.role, user.sso_linked) == (role, True)
        assert not verify_password(user.password_hash, DEMO_PASSWORD)
        for other, _ in DEMO_STAFF:
            account = UserRepository(session).get_by_email(other)
            assert account is not None
            assert not account.sso_linked
