"""FND-06: audit entries are hashed, and the log can be checked for edits, gaps and cuts (pure)."""

from dataclasses import replace
from datetime import UTC, datetime

from trustgrid.audit.entry import GENESIS, AuditEntry, StoredEntry, entry_hash, verify_log

WHEN = datetime(2026, 12, 25, 10, 0, 0, 123456, tzinfo=UTC)


def entry(n: int = 1, **over: object) -> AuditEntry:
    base = AuditEntry(
        id=f"id-{n}",
        occurred_at=WHEN,
        organization_id="org",
        actor_id="u1",
        actor_email="admin@example.com",
        actor_role="admin",
        action="user.updated",
        target_type="user",
        target_id="u2",
        before={"role": "analyst"},
        after={"role": "viewer"},
        request_id="req-1",
    )
    return replace(base, **over)  # type: ignore[arg-type]


def stored(*entries: AuditEntry, start: int = 1) -> list[StoredEntry]:
    return [StoredEntry(start + i, e, entry_hash(e)) for i, e in enumerate(entries)]


def test_fnd_06_the_hash_is_the_same_every_time_whatever_the_key_order() -> None:
    a = entry(before={"role": "analyst", "active": True})
    b = entry(before={"active": True, "role": "analyst"})

    assert entry_hash(a) == entry_hash(b)
    assert len(entry_hash(a)) == 64


def test_fnd_06_changing_any_field_changes_the_hash() -> None:
    base = entry_hash(entry())
    for change in (
        {"id": "other"},
        {"occurred_at": WHEN.replace(microsecond=1)},
        {"organization_id": "x"},
        {"organization_id": None},
        {"actor_id": "u9"},
        {"actor_email": "x@example.com"},
        {"actor_role": "viewer"},
        {"action": "user.created"},
        {"target_type": "organization"},
        {"target_id": "u3"},
        {"before": None},
        {"after": {"role": "admin"}},
        {"request_id": "req-2"},
    ):
        assert entry_hash(entry(**change)) != base, change


def test_fnd_06_a_field_cannot_be_moved_into_another_to_keep_the_hash() -> None:
    assert entry_hash(entry(actor_email="ab", actor_role="c")) != entry_hash(
        entry(actor_email="a", actor_role="bc")
    )


def test_fnd_06_a_clean_log_verifies_and_has_a_head() -> None:
    result = verify_log(stored(entry(1), entry(2), entry(3)))

    assert result.ok is True
    assert result.checked == 3
    assert result.problems == []
    assert len(result.head) == 64


def test_fnd_06_an_empty_log_is_fine_and_its_head_is_the_start() -> None:
    result = verify_log([])

    assert (result.ok, result.checked, result.head) == (True, 0, GENESIS)


def test_fnd_06_an_edited_row_is_found() -> None:
    rows = stored(entry(1), entry(2), entry(3))
    rows[1] = StoredEntry(2, entry(2, after={"role": "admin"}), rows[1].hash)

    result = verify_log(rows)

    assert result.ok is False
    assert [(p.seq, p.kind) for p in result.problems] == [(2, "changed")]


def test_fnd_06_a_removed_row_in_the_middle_is_found_as_a_gap() -> None:
    rows = stored(entry(1), entry(2), entry(3))
    del rows[1]

    result = verify_log(rows)

    assert result.ok is False
    assert [(p.seq, p.kind) for p in result.problems] == [(3, "missing_before")]


def test_fnd_06_a_log_that_does_not_start_at_one_is_missing_its_start() -> None:
    result = verify_log(stored(entry(1), entry(2), start=3))

    assert [(p.seq, p.kind) for p in result.problems] == [(3, "missing_before")]


def test_fnd_06_the_head_changes_when_a_row_is_added_and_when_one_is_cut_off() -> None:
    three = verify_log(stored(entry(1), entry(2), entry(3)))
    two = verify_log(stored(entry(1), entry(2)))

    assert three.head != two.head  # a saved head shows that the end was cut off
    assert verify_log(stored(entry(1), entry(2), entry(3))).head == three.head


def test_fnd_06_the_head_depends_on_the_order_of_the_rows() -> None:
    a = verify_log(stored(entry(1), entry(2)))
    b = verify_log(
        [
            StoredEntry(1, entry(2), entry_hash(entry(2))),
            StoredEntry(2, entry(1), entry_hash(entry(1))),
        ]
    )

    assert a.head != b.head


def test_fnd_06_every_bad_row_is_reported_not_only_the_first() -> None:
    rows = stored(entry(1), entry(2), entry(3))
    rows[0] = StoredEntry(1, entry(1, action="x"), rows[0].hash)
    rows[2] = StoredEntry(3, entry(3, action="y"), rows[2].hash)

    assert [p.seq for p in verify_log(rows).problems] == [1, 3]
