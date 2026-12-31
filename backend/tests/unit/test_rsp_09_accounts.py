"""RSP-09: the accounts under Impact, each once and with what happened to it."""

from types import SimpleNamespace
from typing import Any

import pytest

from trustgrid.db.report_repository import Names
from trustgrid.incidents.privacy import HIDDEN
from trustgrid.reporting.accounts import accounts_of

ANN = ("00uann00000000000000", "ann@corp.example", False)


def told(*actors: tuple[str, str, bool], targets: Any = (), alerts: Any = ()) -> list[str]:
    return accounts_of(Names(actors=set(actors), targets=set(targets)), alerts)


def fired(entity: str, *keys: str, **evidence: Any) -> Any:
    return SimpleNamespace(entity=entity, correlation_keys=list(keys), evidence=evidence)


def test_an_account_that_was_made_is_named_and_marked() -> None:
    made = [("backup.op@corp.example", "user_lifecycle_create", False),
            ("backup.op@corp.example", "user_account_privilege_grant", False)]  # fmt: skip
    assert told(ANN, targets=made) == [
        "backup.op@corp.example (was created or changed)",
        "ann@corp.example (acted)",
    ]


def test_one_that_was_changed_and_acted_is_there_once_with_both() -> None:
    assert told(ANN, targets=[("ANN@corp.example", "password_reset", False)]) == [
        "ann@corp.example (acted, and was created or changed)"
    ]


def test_a_target_known_only_by_its_id_gets_the_name_it_acts_under() -> None:
    assert told(ANN, targets=[(ANN[0], "mfa_reset", False)]) == [
        "ann@corp.example (acted, and was created or changed)"
    ]


def test_several_ways_to_write_one_account_are_one_account() -> None:
    actors = [ANN, ("CORP\\ann", "CORP\\ann", False),
              ("arn:aws:iam::123456789012:user/ann", "ann", False)]  # fmt: skip
    assert told(*actors) == ["ann@corp.example (acted; also seen as CORP\\ann, ann)"]


def test_one_id_with_two_names_is_one_account() -> None:
    assert told(ANN, (ANN[0], "Ann Example", False)) == [
        "ann@corp.example (acted; also seen as Ann Example)"
    ]


def test_the_name_of_a_person_does_not_hide_the_login() -> None:
    found = told(("ann@corp.example", "Ann Example", False), ("00uann00000000000000", "ann", False))
    assert found == ["ann@corp.example (acted; also seen as ann, Ann Example)"]


def test_no_two_lines_say_the_same() -> None:
    assert told(("d-1", "Door 1", False), ("d-2", "Door 1", False)) == ["Door 1 (acted)"]


def test_the_same_name_in_two_companies_is_two_accounts() -> None:
    """And `ann` alone could be either of them, so it stays by itself."""
    found = told(ANN, ("ann@partner.example", "ann@partner.example", False), ("ann", "ann", False))
    assert found == ["ann (acted)", "ann@corp.example (acted)", "ann@partner.example (acted)"]


def test_names_that_are_no_login_are_not_thrown_together() -> None:
    found = told(("unknown", "Door 1", False), ("unknown", "Door 2", False),
                 ("NT AUTHORITY\\SYSTEM", "", False))  # fmt: skip
    assert found == ["Door 1 (acted)", "Door 2 (acted)", "NT AUTHORITY\\SYSTEM (acted)"]


@pytest.mark.parametrize(
    ("action", "failed", "mark"),
    [
        ("create_user", False, "was created or changed"),
        ("user_mfa_factor_reset_all", False, "was created or changed"),
        ("model_job_permission_granted", False, "was created or changed"),
        ("delete_login_profile", False, "was created or changed"),
        ("create_user", True, "named in an alert"),  # it did not work
        ("list_attached_user_policies", False, "named in an alert"),
        ("ticket_opened", False, "named in an alert"),
    ],
)
def test_what_counts_as_a_change(action: str, failed: bool, mark: str) -> None:
    assert told(targets=[("zoe@corp.example", action, failed)]) == [f"zoe@corp.example ({mark})"]


def test_only_failed_attempts_are_not_called_acting() -> None:
    tried = ("ann@corp.example", "ann@corp.example", True)
    assert told(tried) == ["ann@corp.example (only failed attempts)"]
    assert told(tried, ANN) == ["ann@corp.example (acted)"]


def test_accounts_the_alerts_name_are_there_when_their_events_are_not() -> None:
    alerts = [
        fired("bob@corp.example", "user:bob@corp.example"),
        fired("backup.op", "user:ann@corp.example", targets=["backup.op@corp.example"]),
        fired("SRV-1", "device:srv-1", targets=["C:\\x.exe"]),
        fired("left-pad", targets=["left-pad"]),  # a package
        fired("ANN", "user:ann"),
    ]
    assert told(ANN, alerts=alerts) == [
        "ann@corp.example (acted; also seen as ANN)",
        "backup.op@corp.example (named in an alert)",
        "bob@corp.example (named in an alert)",
    ]


def test_with_nothing_else_the_alerts_say_what_they_are_about() -> None:
    assert told(alerts=[fired("SRV-1", "device:srv-1")]) == ["SRV-1 (named in an alert)"]
    assert told() == []


def test_a_hidden_alert_gives_nothing_away() -> None:
    hidden = fired("Registered people", "user:cand-1041", **{HIDDEN: True}, targets=["a@b.example"])
    assert told(ANN, alerts=[hidden]) == ["ann@corp.example (acted)"]
    assert told(alerts=[hidden]) == ["Registered people"]
