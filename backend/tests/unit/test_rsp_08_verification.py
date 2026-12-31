"""RSP-08: the rules of a second-channel check, on the service."""

import itertools
import random
import string
import time
import unicodedata
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from access_helpers import simulated, state_of
from helpers import make_app, make_settings
from incident_helpers import NOW
from trustgrid.core.errors import ConflictError, InvalidRequestError
from trustgrid.db.models import SimulatedTargetRecord, VerificationRecord
from trustgrid.response.adapters import ActionError
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.verification import action
from trustgrid.verification.secrets import holds_a_secret
from trustgrid.verification.service import VerificationService, status_at

ACTING = make_settings(action_mode="approval")
MINUTE = timedelta(minutes=1)


@pytest.fixture
def world() -> Iterator[tuple[Session, VerificationService, str]]:
    app = make_app()
    target = simulated(app)
    with app.state.session_factory() as session:
        yield session, VerificationService(session), target
    app.state.engine.dispose()


def create(service: VerificationService, **more: Any) -> VerificationRecord:
    values = {
        "organization_id": DEFAULT, "request_type": "password_reset",
        "subject": "ann@corp.example", "requested_via": "email", "note": None,
        "email": "a@x.test", "minutes": 60, "now": NOW,
    }  # fmt: skip
    return service.create(**{**values, **more})


def complete(service: VerificationService, made: VerificationRecord, **more: Any) -> None:
    values = {"channel": "phone_on_file", "passed": True, "evidence": "Called back"}
    service.complete(made.id, **{**values, "email": "b@x.test", "now": NOW + MINUTE, **more})


def state(session: Session, target: str) -> dict[str, Any]:
    found = session.get(SimulatedTargetRecord, target)
    assert found is not None
    session.refresh(found)
    return dict(found.state)


def test_rsp_08_t02_verified_through_the_second_channel_allows_the_action(world: Any) -> None:
    session, service, target = world
    made = create(service)
    complete(service, made)
    assert (made.status, made.channel, made.completed_by) == (
        "verified", "phone_on_file", "b@x.test",
    )  # fmt: skip
    service.perform(made.id, settings=ACTING, now=NOW + 2 * MINUTE)
    assert (made.status, made.used_at) == ("used", NOW + 2 * MINUTE)
    assert state(session, target)["must_change_password"] is True


@pytest.mark.parametrize("result", [None, False])
def test_rsp_08_t03_unverified_blocks_the_action(world: Any, result: bool | None) -> None:
    session, service, target = world
    before = state(session, target)
    made = create(service)
    if result is False:
        complete(service, made, passed=False)
    with pytest.raises(ConflictError, match="confirmed|failed"):
        service.perform(made.id, settings=ACTING, now=NOW + 2 * MINUTE)
    assert state(session, target) == before
    assert made.used_at is None


def test_rsp_08_t04_a_request_older_than_its_time_has_expired(world: Any) -> None:
    session, service, target = world
    before = state(session, target)
    end = NOW + timedelta(hours=1)
    waiting, checked = create(service), create(service)
    complete(service, checked)
    for made in (waiting, checked):
        assert status_at(made, end - MINUTE) != "expired"
        assert status_at(made, end) == "expired"
    with pytest.raises(ConflictError, match="run out"):
        complete(service, waiting, now=end)
    for made in (waiting, checked):
        with pytest.raises(ConflictError, match="run out"):
            service.perform(made.id, settings=ACTING, now=end)
    assert state(session, target) == before


def test_rsp_08_a_check_that_is_only_a_record_stays_true(world: Any) -> None:
    _, service, _ = world
    made = create(service, request_type="remote_hire", subject="Ann Lee")
    complete(service, made, channel="video_call")
    assert status_at(made, NOW + timedelta(days=400)) == "verified"
    with pytest.raises(ConflictError, match="only a record"):
        service.perform(made.id, settings=ACTING, now=NOW + 2 * MINUTE)


@pytest.mark.parametrize("passed", [True, False])
def test_rsp_08_the_same_channel_proves_nothing(world: Any, passed: bool) -> None:
    _, service, _ = world
    made = create(service, requested_via="chat")
    with pytest.raises(InvalidRequestError, match="another one"):
        complete(service, made, channel="chat", passed=passed)
    assert (made.status, made.channel) == ("pending", None)


def test_rsp_08_a_check_is_good_for_one_action(world: Any) -> None:
    _, service, _ = world
    made = create(service, request_type="mfa_reset")
    complete(service, made)
    service.perform(made.id, settings=ACTING, now=NOW + 2 * MINUTE)
    with pytest.raises(ConflictError, match="done already"):
        service.perform(made.id, settings=ACTING, now=NOW + 3 * MINUTE)
    with pytest.raises(ConflictError, match="on record already"):
        complete(service, made, passed=False)


def test_rsp_08_what_did_not_work_can_be_tried_again(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    session, service, target = world
    nobody = create(service, subject="nobody@corp.example")
    complete(service, nobody)
    with pytest.raises(ConflictError, match="No such account.*can still be used"):
        service.perform(nobody.id, settings=ACTING, now=NOW + 2 * MINUTE)
    assert nobody.status == "verified"

    made = create(service)
    complete(service, made)

    def fail(*_a: Any, **_k: Any) -> None:
        raise ActionError("The directory did not answer")

    with monkeypatch.context() as patched:
        patched.setattr(action, "act_on_account", fail)
        with pytest.raises(ConflictError, match="did not answer"):
            service.perform(made.id, settings=ACTING, now=NOW + 2 * MINUTE)
    assert (made.status, made.used_at) == ("verified", None)
    service.perform(made.id, settings=ACTING, now=NOW + 3 * MINUTE)
    assert made.status == "used"
    assert state(session, target)["must_change_password"] is True


def test_rsp_08_the_protection_check_stores_nothing(world: Any) -> None:
    session, _, _ = world
    settings = make_settings(protected_accounts="ann@corp.example")
    assert action.why_protected(session, settings, DEFAULT, "ANN@corp.example")
    session.flush()
    assert len(list(session.scalars(select(SimulatedTargetRecord)))) == 1


def test_rsp_08_helpers_agree() -> None:
    app = make_app()
    assert state_of(app, simulated(app))["enabled"] is True


SECRETS = [
    "One-time password 482913",
    "pin-code 4821",
    "code - 482-913",
    "Codes: (482913)",
    "482913 (OTP)",
    "New password is Summer2026!",
    "password: hunter2",
    "Set the password to Blue-Horse-77",
    "pwd=abc123",
    "PIN 4821",
    "pin code: 482193",
    "He read back the code 482913",
    "The one-time code was 482 913",
    "OTP=482913",
    "Code they gave me: 482913",
    "Code 1234-5678",
    "482913 was the code from the app",
    "482913 is his one-time code",
    "ｃｏｄｅ 482913",
    "Tr0ub4dor&3xx",
    "It is now 'Winter#2026x'",
    "-----BEGIN RSA PRIVATE KEY----- MIIE",
    "Key AKIAIOSFODNN7EXAMPLE",
    "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY1x2",
    "otpauth://totp/Ann?secret=JBSWY3DP",
    "Recovery key: 9f8a-22bc-1d0e",
    "https://ann:s3cr3t@host.example",
]  # fmt: skip

FINE = [
    "Old code 2026-12-25, new one follows",
    "Code of the form HR-448213",
    "482913-X is not the one-time code",
    "Did not read the code. 482913 is the ticket",
    "Pinned the 2026 list next to the code",
    "Called back on the number on file, knew the manager's name",
    "Called 555-0134, confirmed employee ID 448213",
    "Call back to +1 202 555 0134 at 14:05",
    "Password was changed on 2026-12-01 according to HR",
    "Password is expired, she could not sign in",
    "Asked for a password reset; ticket HR-20261",
    "The password is 90 days old",
    "Code word matched",
    "Did not ask for the code or the password",
    "Employee code 448213 matches the badge",
    "Zip code 941051, area code 202",
    "Ticket code 482913",
    "Sent a one-time code to the phone on file; she read it back correctly",
    "Compared the code of conduct signature from 2024-05-06",
    "Showed badge B4821 and passport at the desk, room 4B",
    "Video call with Ann.Lee2@corp.example, see INC-0042 and case 20261225",
    "Meeting https://meet.example/Room42?x=1 with the manager",
    "Verification 8d5c5f0e-1b1a-4a5e-9f60-0c2f3f0f6a11",
    "Token was returned to the desk",
    "Hardware token serial SN-448213 seen on camera",
    "Pin on the map matched the office",
    "The secret question was answered",
    "Password: verified by phone",
    "Vendor code 482913, invoice 2026/4471",
    "Manager (Ben) approved at 09:30 on 12/24/2026.",
]


@pytest.mark.parametrize("text", SECRETS)
def test_rsp_08_text_with_a_secret_is_recognised(text: str) -> None:
    assert holds_a_secret(text)


@pytest.mark.parametrize("text", FINE)
def test_rsp_08_ordinary_evidence_is_not_refused(text: str) -> None:
    assert not holds_a_secret(text)


LIMIT = 0.05  # seconds; the slowest took 0.004 when this was written
MARKS = [*string.punctuation, "–", "—", "…", "“", "·", " "]
FRAMES = [
    "code {}", "The code: {} ok", "Code:\n{}\nasked by phone", "pin {} 1", "password is {} x",
    "482913 {} x", "one-time {} code", "://{}", "-----BEGIN {}", "eyJ{}", "secret={}", "{}",
]  # fmt: skip


def _seconds(text: str) -> float:
    """Of this thread's own work. What was slow is tried again: the interpreter may have paused to
    clean up, but a slow pattern is slow every time."""
    best = 1e9
    for _ in range(3):
        start = time.thread_time()
        holds_a_secret(text)
        best = min(best, time.thread_time() - start)
        if best < LIMIT:
            break
    return best


@pytest.mark.parametrize("frame", FRAMES)
def test_rsp_08_long_runs_of_any_mark_are_looked_at_quickly(frame: str) -> None:
    chance = random.Random(8)  # noqa: S311
    pieces = [*MARKS, *(a + b for a, b in itertools.combinations(MARKS, 2))]
    pieces += ["".join(chance.choices(MARKS, k=480)) for _ in range(50)]
    # Short ones first: a pattern that doubles its time with each mark fails there, in seconds.
    for length in (22, 480):
        for piece in pieces:
            text = frame.format((piece * length)[:length])
            assert _seconds(text) < LIMIT, text[:40]


@pytest.mark.parametrize(
    "piece",
    [
        "code ", "code is ", "code: ", "is was the ", "a:", "://", "://a:", "pin ", "pin: ", "Aa1",
        "otp ( ", "1 ", "1-", "1", "123 ", "482913 ", "482913 is ", "the one-time ", "password ",
        "password is ", "secret=", "eyJ-", "sk-", "ghp_", "-----BEGIN A ", "a", "A", "x!", "'",
    ],
)  # fmt: skip
def test_rsp_08_long_runs_of_any_word_are_looked_at_quickly(piece: str) -> None:
    assert _seconds((piece * 500)[:500]) < LIMIT


def test_rsp_08_text_that_grows_when_it_is_normalised_is_cut() -> None:
    assert len(unicodedata.normalize("NFKC", "\ufdfa" * 500)) == 9000
    assert _seconds("\ufdfa" * 500) < LIMIT


def test_rsp_08_a_divider_line_under_a_heading_is_no_secret() -> None:
    assert not holds_a_secret("Code:\n" + "-" * 60 + "\nAsked by phone, ticket 482913")
    assert holds_a_secret("Code:\n" + "-" * 60 + "\n482913")
