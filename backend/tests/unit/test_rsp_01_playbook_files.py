"""RSP-01: playbooks as files: what they may say, and what is wrong with a broken one."""

import os
from pathlib import Path

import pytest

from response_helpers import playbook, write
from trustgrid.response import conditions
from trustgrid.response.conditions import ConditionError
from trustgrid.response.playbook import MAX_BYTES, MAX_STEPS, load
from trustgrid.response.store import PlaybookStore

FACTS = {
    "severity": "high", "status": "open", "priority": 70, "surfaces": ["identity", "cloud"],
    "labels": [], "rules": ["DR-011"], "entities": ["Ann@corp.example"],
}  # fmt: skip


def step(text: str) -> str:
    return f"\n  - {text}\n"


@pytest.mark.parametrize(
    ("text", "holds"),
    [
        ("${incident.severity} == 'high'", True),
        ('${incident.severity} == "critical"', False),
        ("${incident.severity} != 'critical'", True),
        ("${ incident.severity } in ['low', 'high']", True),
        ("${incident.severity} in ['low']", False),
        ("${incident.priority} == 70", True),
        ("${incident.priority} != 70", False),
        ("'cloud' in ${incident.surfaces}", True),
        ("'saas' in ${incident.surfaces}", False),
        ("${incident.surfaces} in ['saas', 'cloud']", True),
        ("${incident.labels} in ['ransomware']", False),
        ("'dr-011' in ${incident.rules}", True),
        ("'ann@CORP.example' in ${incident.entities}", True),
    ],
)
def test_rsp_01_conditions(text: str, holds: bool) -> None:
    condition = conditions.parse(text)
    assert condition.holds(FACTS) is holds
    assert text in condition.why_not(FACTS)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "true",
        "${incident.severity}",
        "${incident.severity} == high",  # no quotes
        "${incident.severity} == 'hgih'",  # never true
        "${incident.severity} == 'high' or 1 == 1",
        "${incident.severity} = 'high'",
        "${incident.severity} > 'low'",
        "${incident.severity} in 'high'",
        "${incident.severity} in []",
        "${incident.severity} in ['high' 'low']",
        "${incident.severity} in ['high',]",
        "'high' in ${incident.severity}",
        "${incident.surfaces} == 'cloud'",
        "${incident.priority} == '70'",
        "${incident.priority} == 7.5",
        "'a' == 'a'",
        "${incident.password} == 'x'",
        "${incident.severity.__class__} == 'x'",
        "${incident.__class__} == 'x'",
        "__import__('os').system('id') == 'x'",
        "${incident.entities} in [${incident.surfaces}]",
        "'" + "x" * 400 + "' in ${incident.entities}",
    ],
)
def test_rsp_01_a_condition_that_is_not_one_is_refused(text: str) -> None:
    with pytest.raises(ConditionError):
        conditions.parse(text)


def test_rsp_01_the_documented_playbook_is_read() -> None:
    """The example of docs/PROJECT.md section 15, word for word."""
    loaded = load(
        """
id: PB-001
name: Contain a compromised identity
trigger: {incident_severity: [high, critical], surface: identity}
on_error: stop
steps:
  - action: revoke_sessions
    target: ${incident.actor}
    timeout: 30s
  - action: disable_account
    target: ${incident.actor}
    when: ${incident.severity} == 'critical'
  - action: revoke_oauth_grants
    target: ${incident.actor}
  - action: notify
    channel: analyst-queue
"""
    )
    assert loaded.problem is None
    assert loaded.playbook is not None
    assert loaded.playbook.mode == "manual"  # unless it says otherwise
    assert [s.timeout for s in loaded.playbook.steps] == [30, 30, 30, 30]
    assert loaded.playbook.trigger.words() == (
        "A high or critical incident on the identity surface"
    )


BROKEN = {
    "not yaml": ("id: [", "not valid YAML"),
    "a list": ("- a\n- b", "a playbook is a YAML mapping"),
    "empty": ("", "a playbook is a YAML mapping"),
    "no steps": (playbook(" []"), "steps"),
    "too many steps": (
        playbook(
            "".join(
                f"\n  - {{action: notify, name: n{n}, channel: a}}" for n in range(MAX_STEPS + 1)
            )
        ),
        "steps",
    ),
    "unknown action": (playbook(step("{action: format_disk, target: '${incident.hosts}'}")),
                       "no action format_disk"),
    "unknown key": (playbook(step("{action: notify, channel: a, shell: id}")), "not a known"),
    "unknown top key": (playbook(more="run_as: root"), "run_as: not a known setting"),
    "fixed target": (playbook(step("{action: disable_account, target: ann}")), "a target is"),
    "unknown target": (
        playbook(step("{action: disable_account, target: '${incident.everyone}'}")), "no target"),
    "wrong kind": (playbook(step("{action: isolate_host, target: '${incident.actor}'}")),
                   "acts on hosts"),
    "no target": (playbook(step("{action: disable_account}")), "needs a target"),
    "notify a target": (
        playbook(step("{action: notify, channel: a, target: '${incident.actor}'}")), "no target"),
    "channel with a path": (playbook(step("{action: notify, channel: ../../etc}")), "channel"),
    "message with a name": (
        playbook(step("{action: notify, channel: a, message: 'see ${incident.title}'}")),
        "a message can hold only"),
    "message with code": (
        playbook(step("{action: notify, channel: a, message: '${7*7}'}")), "must be a field"),
    "bad condition": (
        playbook(step("{action: notify, channel: a, when: 1 == 1}")), "one side must be"),
    "timeout zero": (playbook(step("{action: notify, channel: a, timeout: 0s}")), "timeout"),
    "timeout too long": (playbook(step("{action: notify, channel: a, timeout: 10m}")), "timeout"),
    "timeout in words": (playbook(step("{action: notify, channel: a, timeout: soon}")), "timeout"),
    "bad mode": (playbook(mode="always"), "mode"),
    "bad severity": (playbook().replace("[high, critical]", "[urgent]"), "incident_severity"),
    "no severity": (playbook().replace("incident_severity: [high, critical]", ""),
                    "this is required"),
    "bad id": (playbook(id="'../x'"), "id"),
    "two steps with one name": (
        playbook(step("{action: notify, channel: a}") + step("{action: notify, channel: b}")),
        "two steps are called"),
    "a key twice": (playbook(more="mode: auto"), "mode is given twice"),
    "an alias": (playbook(more="description: &a x\nname2: *a"), "anchors and aliases"),
    "a python object": (
        playbook(more="description: !!python/object/apply:os.system ['id']"), "not valid YAML"),
    "a merge": (playbook(more="<<: {on_error: continue}"), "merging"),
}  # fmt: skip


@pytest.mark.parametrize("name", BROKEN)
def test_rsp_01_a_broken_file_says_what_is_wrong(name: str) -> None:
    text, message = BROKEN[name]
    loaded = load(text)
    assert loaded.playbook is None
    assert loaded.problem is not None
    assert message in loaded.problem


def test_rsp_01_a_problem_names_its_line() -> None:
    loaded = load(
        "id: X-1\nname: N\ntrigger: {incident_severity: high}\nsteps:\n  - action: nope\n"
    )
    assert loaded.problem is not None
    assert loaded.problem.startswith("line 5: ")
    assert loaded.id == "X-1"


def test_rsp_01_hostile_yaml_is_refused_quickly() -> None:
    bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"{chr(98 + n)}: &{chr(98 + n)} [{','.join(['*' + chr(97 + n)] * 9)}]\n" for n in range(9)
    )
    for text in (bomb, "[" * 30_000, "{" * 30_000, "a: " * 5_000, "x" * (MAX_BYTES + 1), "\0", "﻿a"):
        assert load(text).problem is not None


def test_rsp_01_the_playbooks_that_ship(tmp_path: Path) -> None:
    entries = PlaybookStore(tmp_path / "none").entries()
    assert [e.id for e in entries] == [f"PB-00{n}" for n in range(1, 7)]
    assert [e.problem for e in entries] == [None] * 6
    assert {e.source for e in entries} == {"built_in"}
    hypervisor = next(e.playbook for e in entries if e.id == "PB-005")
    assert hypervisor is not None
    assert "isolate_host" not in {s.action for s in hypervisor.steps}
    assert hypervisor.mode == "manual"


def test_rsp_01_files_are_read_once_and_again_after_an_edit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustgrid.response import store as module

    read: list[int] = []
    real = module.load
    monkeypatch.setattr(module, "load", lambda text: read.append(1) or real(text))
    store = PlaybookStore(tmp_path / "mine", tmp_path / "none")
    assert store.entries() == []
    path = write(tmp_path / "mine", playbook())
    first = store.get("T-1")
    assert first is not None
    assert first == store.get("T-1")
    assert len(read) == 1
    path.write_text(playbook(name="Second"))
    os.utime(path, ns=(1, 1))
    second = store.get("T-1")
    assert second is not None
    assert second.playbook is not None
    assert second.playbook.name == "Second"
    assert second.version != first.version


def test_rsp_01_a_broken_file_cannot_run_and_hides_nothing(tmp_path: Path) -> None:
    built_in, mine = tmp_path / "built_in", tmp_path / "mine"
    write(built_in, playbook(id="PB-9", mode="auto"))
    store = PlaybookStore(mine, built_in)
    path = write(mine, playbook(id="PB-9", mode="manual"), "own.yaml")
    entry = store.get("PB-9")
    assert entry is not None
    assert entry.source == "yours"
    for broken in ("id: PB-9\nsteps: [", "steps: ["):  # the id can be read, or was known
        path.write_text(broken)
        entry = store.get("PB-9")
        assert entry is not None
        assert entry.playbook is None  # not the built-in one, which would start on its own
        assert entry.problem is not None
        assert entry.source == "yours"
    path.unlink()
    entry = store.get("PB-9")
    assert entry is not None
    assert entry.source == "built_in"


def test_rsp_01_odd_files(tmp_path: Path) -> None:
    mine = tmp_path / "mine"
    write(mine, playbook(id="A-1"), "a.yaml")
    write(mine, playbook(id="A-1", mode="auto"), "b.yml")
    write(mine, "x", "notes.txt")
    (mine / "link.yaml").symlink_to(mine / "a.yaml")
    (mine / "folder.yaml").mkdir()
    (mine / "bytes.yaml").write_bytes(b"\xff\xfe\x00")
    (mine / "big.yaml").write_text("#" * (MAX_BYTES + 1))
    found = {e.id: e for e in PlaybookStore(mine, tmp_path / "none").entries()}
    assert set(found) == {
        "A-1", "b.yml", "bytes.yaml", "big.yaml", "link.yaml", "folder.yaml",
    }  # fmt: skip
    assert found["A-1"].problem is None
    assert found["b.yml"].problem == "a.yaml already defines the playbook A-1"
    for name, why in (
        ("bytes.yaml", "the file cannot be read as UTF-8 text"),
        ("big.yaml", "a playbook file is at most"),
        ("link.yaml", "a link is not followed"),
        ("folder.yaml", "this is not a file"),
    ):
        problem = found[name].problem
        assert problem is not None
        assert problem.startswith(why)
        assert "no built-in playbook starts by itself" in problem


# Whatever is wrong with one file, the others go on ---------------------------------------------
VALUES = ("!!int ''", "!!bool maybe", "!!timestamp soon", "!!float ''", "2026-13-01")


@pytest.mark.parametrize("value", VALUES)
def test_rsp_01_a_value_that_yaml_cannot_make(tmp_path: Path, value: str) -> None:
    text = playbook(id="X-1").replace("name: Test", f"name: {value}")
    loaded = load(text)
    assert (loaded.id, loaded.playbook) == ("X-1", None)
    assert loaded.problem is not None
    assert loaded.problem.startswith("line 2: ")
    write(tmp_path, playbook(id="A-1"), "a.yaml")
    write(tmp_path, text, "b.yaml")
    found = {e.id: e for e in PlaybookStore(tmp_path, tmp_path / "none").entries()}
    assert found["A-1"].playbook is not None
    assert found["X-1"].problem == loaded.problem


def test_rsp_01_loading_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustgrid.response import playbook as module

    monkeypatch.setattr(module.Playbook, "model_validate", lambda _data: {}["nobody saw this"])
    loaded = load(playbook(id="X-1"))
    assert (loaded.id, loaded.problem) == ("X-1", "not a valid playbook")


@pytest.mark.parametrize(
    ("text", "line"),
    [
        (playbook("\n  - action: notify\n    channel: a\n    when:\n"), 9),
        (playbook("\n  - {action: notify, channel: a, when: null}"), 7),
        (playbook("\n  - {action: notify, channel: a, when: ~}"), 7),
        (playbook().replace("high, critical]}", "high, critical], label: }"), 4),  # any label
    ],
)
def test_rsp_01_a_key_without_a_value_is_refused(text: str, line: int) -> None:
    """An empty condition would mean: always."""
    loaded = load(text)
    assert loaded.playbook is None
    assert loaded.problem is not None
    assert f"line {line}: " in loaded.problem
    assert "is empty" in loaded.problem


@pytest.mark.parametrize("timeout", ["true", "'\u0663\u0660s'"])
def test_rsp_01_a_time_is_a_number(timeout: str) -> None:
    assert load(playbook(f"\n  - {{action: notify, channel: a, timeout: {timeout}}}")).problem


def _automatic(store: PlaybookStore) -> list[str]:
    return [e.id for e in store.automatic()]


@pytest.mark.parametrize("what", ["too big", "not UTF-8", "indented", "a link", "a folder"])
def test_rsp_01_a_file_nobody_can_place_holds_the_built_in_ones_back(
    tmp_path: Path, what: str
) -> None:
    """After a restart nothing remembers which built-in playbook that file had replaced."""
    built_in, mine = tmp_path / "built_in", tmp_path / "mine"
    write(built_in, playbook(id="PB-9", mode="auto"))
    write(mine, playbook(id="M-1", mode="auto"), "good.yaml")
    text = playbook(id="PB-9")
    path = write(mine, text, "own.yaml")
    assert _automatic(PlaybookStore(mine, built_in)) == ["M-1"]
    if what == "too big":
        path.write_text(text + "#" * MAX_BYTES)
    elif what == "not UTF-8":
        path.write_bytes(text.replace("Test", "Caf\xe9").encode("latin-1"))
    elif what == "indented":
        path.write_text(" " + text)
    else:
        path.unlink()
        if what == "a link":
            path.symlink_to(write(tmp_path / "elsewhere", text))
        else:
            path.mkdir()
    store = PlaybookStore(mine, built_in)  # as after a restart
    assert _automatic(store) == ["M-1"]  # your own ones go on
    entry = store.get("own.yaml")
    assert entry is not None
    assert "no built-in playbook starts by itself" in (entry.problem or "")
    assert store.get("PB-9") is not None  # it can still be asked for by hand
    path.rmdir() if what == "a folder" else path.unlink()
    assert _automatic(store) == ["M-1", "PB-9"]


def test_rsp_01_too_many_files_are_said_and_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustgrid.response import store as module

    monkeypatch.setattr(module, "MAX_FILES", 2)
    for n in range(4):
        write(tmp_path / "mine", playbook(id=f"M-{n}", mode="auto"), f"m{n}.yaml")
    store = PlaybookStore(tmp_path / "mine")
    assert _automatic(store) == ["M-0", "M-1"]
    entry = store.get("mine")
    assert entry is not None
    assert (entry.problem or "").startswith("2 more files were not read")


def test_rsp_01_detection_never_waits_for_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It holds the database's only lock, so it takes what was read at the last look."""
    from trustgrid.response import store as module

    write(tmp_path, playbook(id="M-1", mode="auto"), "a.yaml")
    store = PlaybookStore(tmp_path, tmp_path / "none")
    store.watch(True)
    write(tmp_path, playbook(id="M-2", mode="auto"), "b.yaml")
    read: list[int] = []
    real = module.load
    monkeypatch.setattr(module, "load", lambda text: read.append(1) or real(text))
    with store._lock:  # somebody is reading a folder of hostile files
        assert _automatic(store) == ["M-1"]
    assert read == []
    store.look()
    assert _automatic(store) == ["M-1", "M-2"]
    store.watch(False)
    write(tmp_path, playbook(id="M-3", mode="auto"), "c.yaml")
    assert _automatic(store) == ["M-1", "M-2", "M-3"]


@pytest.mark.parametrize(
    ("rules", "labels", "severity", "fits"),
    [
        ([], ["ransomware"], "high", True),
        ([], ["fast_exfiltration"], "critical", True),
        (["DR-031"], [], "critical", True),
        (["DR-029"], [], "critical", True),
        (["DR-013"], [], "medium", False),
        (["DR-001"], [], "critical", False),
    ],
)
def test_rsp_01_when_hosts_are_isolated(
    rules: list[str], labels: list[str], severity: str, fits: bool
) -> None:
    entry = PlaybookStore().get("PB-003")
    assert entry is not None
    assert entry.playbook is not None
    facts = {"rules": rules, "labels": labels, "severity": severity, "surfaces": ["endpoint"]}
    assert entry.playbook.trigger.fits(facts) is fits
