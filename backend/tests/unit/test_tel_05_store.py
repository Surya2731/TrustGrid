"""TEL-05: where rules come from; edits are picked up without a restart, and a broken edit does
not take a rule down."""

import os
from pathlib import Path

from trustgrid.detect.store import RuleStore

RULE = """id: R-1
name: Failed logins
severity: medium
type: threshold
match: {{action: login}}
threshold: {threshold}
window: 5m
"""


def write(folder: Path, name: str, threshold: int = 10, rule_id: str = "R-1") -> Path:
    path = folder / name
    path.write_text(RULE.format(threshold=threshold).replace("R-1", rule_id))
    return path


def bump(path: Path) -> None:
    """Make the file look modified even on a file system with coarse clocks."""
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))


def test_tel_05_t06_an_edited_rule_is_live_on_the_next_call_without_a_restart(
    tmp_path: Path,
) -> None:
    path = write(tmp_path, "r1.yaml", threshold=10)
    store = RuleStore(tmp_path)
    (first,), _ = store.current()

    path.write_text(path.read_text().replace("threshold: 10", "threshold: 3"))
    bump(path)
    (second,), problems = store.current()

    assert (first.rule.threshold, second.rule.threshold) == (10, 3)  # type: ignore[union-attr]
    assert first.version != second.version
    assert problems == []


def test_tel_05_nothing_is_re_read_when_nothing_changed(tmp_path: Path) -> None:
    write(tmp_path, "r1.yaml")
    store = RuleStore(tmp_path)
    (first,), _ = store.current()
    (again,), _ = store.current()

    assert first is again  # the same object: no re-parse


def test_tel_05_a_new_file_appears_and_a_deleted_one_goes(tmp_path: Path) -> None:
    store = RuleStore(tmp_path)
    assert store.current() == ([], [])

    extra = write(tmp_path, "r2.yaml", rule_id="R-2")
    assert [e.rule.id for e in store.current()[0]] == ["R-2"]
    extra.unlink()
    assert store.current()[0] == []


def test_tel_05_a_broken_edit_keeps_the_last_good_rule_and_names_the_line(tmp_path: Path) -> None:
    path = write(tmp_path, "r1.yaml", threshold=10)
    store = RuleStore(tmp_path)
    store.current()

    path.write_text(path.read_text().replace("threshold: 10", "threshold: lots"))
    bump(path)
    entries, problems = store.current()

    assert [e.rule.threshold for e in entries] == [10]  # type: ignore[union-attr]
    (problem,) = problems
    assert problem.file == "r1.yaml"
    assert problem.still_using_previous is True
    assert [(e.line, e.path) for e in problem.errors] == [(6, "threshold")]


def test_tel_05_fixing_the_file_clears_the_problem(tmp_path: Path) -> None:
    path = write(tmp_path, "r1.yaml")
    store = RuleStore(tmp_path)
    store.current()
    path.write_text("not: [valid")
    bump(path)
    assert store.current()[1]
    path.write_text(RULE.format(threshold=4))
    bump(path)

    entries, problems = store.current()

    assert problems == []
    assert entries[0].rule.threshold == 4


def test_tel_05_a_file_that_was_never_valid_is_reported_and_not_loaded(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("id: x\n")

    entries, problems = RuleStore(tmp_path).current()

    assert entries == []
    assert problems[0].still_using_previous is False
    assert problems[0].errors


def test_tel_05_a_file_of_your_own_replaces_the_built_in_rule_with_the_same_id(
    tmp_path: Path,
) -> None:
    builtin, custom = tmp_path / "builtin", tmp_path / "custom"
    builtin.mkdir()
    custom.mkdir()
    write(builtin, "r1.yaml", threshold=10)
    write(builtin, "r2.yaml", rule_id="R-2")
    write(custom, "mine.yaml", threshold=2)

    entries, problems = RuleStore(builtin, custom).current()

    by_id = {e.rule.id: e for e in entries}
    assert problems == []
    assert (by_id["R-1"].source, by_id["R-1"].rule.threshold) == ("custom", 2)  # type: ignore[union-attr]
    assert by_id["R-2"].source == "builtin"


def test_tel_05_two_files_of_the_same_folder_with_one_id_are_a_problem(tmp_path: Path) -> None:
    write(tmp_path, "a.yaml", threshold=5)
    write(tmp_path, "b.yaml", threshold=6)

    entries, problems = RuleStore(tmp_path).current()

    assert len(entries) == 1
    assert [p.file for p in problems] == ["b.yaml"]
    assert "already defines" in problems[0].errors[0].message


def test_tel_05_only_yaml_regular_files_are_read(tmp_path: Path) -> None:
    write(tmp_path, "ok.yaml")
    (tmp_path / "notes.txt").write_text("x")
    target = tmp_path / "elsewhere.yaml"
    write(tmp_path, "elsewhere.yaml", rule_id="R-9")
    (tmp_path / "link.yaml").symlink_to(target)
    (tmp_path / "dir.yaml").mkdir()

    entries, problems = RuleStore(tmp_path).current()

    assert sorted(e.file for e in entries) == ["elsewhere.yaml", "ok.yaml"]
    assert problems == []


def test_tel_05_a_missing_or_unreadable_folder_is_not_an_error(tmp_path: Path) -> None:
    assert RuleStore(tmp_path / "nope", tmp_path / "also-nope").current() == ([], [])


def test_tel_05_reload_rereads_everything(tmp_path: Path) -> None:
    write(tmp_path, "r1.yaml")
    store = RuleStore(tmp_path)
    (first,), _ = store.current()

    (again,), _ = store.reload()

    assert first is not again
    assert first.version == again.version
