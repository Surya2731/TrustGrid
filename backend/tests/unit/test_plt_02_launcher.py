"""PLT-02: the parts of scripts/trustgrid.py that need no running server."""

import socket
import stat
import subprocess
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from script_helpers import free_ports, load_script

SECRET = "s" * 40


@pytest.fixture
def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The script, working in an empty project folder instead of the real one."""
    module = load_script("trustgrid")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    return module


def test_plt_02_the_secret_is_made_once_and_is_private(script: ModuleType, tmp_path: Path) -> None:
    env, data_dir = script.settings_for({})
    assert data_dir == tmp_path / "data"
    assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
    file = data_dir / "jwt-secret"
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert file.read_text().strip() == env["TRUSTGRID_JWT_SECRET"]
    assert script.settings_for({})[0]["TRUSTGRID_JWT_SECRET"] == env["TRUSTGRID_JWT_SECRET"]


def test_plt_02_every_new_folder_gets_its_own_secret(script: ModuleType, tmp_path: Path) -> None:
    one = script.read_or_make_secret(tmp_path / "one")
    assert one != script.read_or_make_secret(tmp_path / "two")


def test_plt_02_a_damaged_secret_file_is_reported_without_its_content(
    script: ModuleType, tmp_path: Path
) -> None:
    file = tmp_path / "jwt-secret"
    file.write_text("half-written")
    with pytest.raises(script.Problem, match="damaged") as caught:
        script.read_or_make_secret(file)
    assert "half-written" not in str(caught.value)
    assert file.read_text() == "half-written"  # never replaced behind someone's back


def test_plt_02_an_open_secret_file_is_closed_to_others(script: ModuleType, tmp_path: Path) -> None:
    file = tmp_path / "jwt-secret"
    file.write_text(SECRET)
    file.chmod(0o644)
    assert script.read_or_make_secret(file) == SECRET
    assert stat.S_IMODE(file.stat().st_mode) == 0o600


def test_plt_02_the_environment_wins_over_the_env_file(script: ModuleType, tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"TRUSTGRID_JWT_SECRET={SECRET}\nTRUSTGRID_DATA_DIR=./mine\n")
    env, data_dir = script.settings_for({"TRUSTGRID_JWT_SECRET": "e" * 40})
    assert env["TRUSTGRID_JWT_SECRET"] == "e" * 40
    assert data_dir == tmp_path / "mine"
    assert env["TRUSTGRID_DB_URL"] == f"sqlite:///{tmp_path}/mine/trustgrid.db"

    env, data_dir = script.settings_for({"TRUSTGRID_DATA_DIR": str(tmp_path / "other")})
    assert env["TRUSTGRID_JWT_SECRET"] == SECRET
    assert data_dir == tmp_path / "other"
    assert not (data_dir / "jwt-secret").exists()  # the one in .env is used, so none is made


def test_plt_02_the_example_env_file_can_be_copied_unchanged(
    script: ModuleType, tmp_path: Path
) -> None:
    example = Path(__file__).resolve().parents[3] / ".env.example"
    (tmp_path / ".env").write_text(example.read_text())
    values = script.read_env_file(tmp_path / ".env")
    assert "TRUSTGRID_JWT_SECRET" not in values  # blank in the example, with a comment after it
    assert values["TRUSTGRID_ENV"] == "dev"
    env, data_dir = script.settings_for({})
    assert len(env["TRUSTGRID_JWT_SECRET"]) >= 32
    assert data_dir == tmp_path / "data"


@pytest.mark.parametrize(
    ("line", "value"),
    [
        ("A=plain", "plain"),
        ("A = spaced  # a comment", "spaced"),
        ("export A='quoted # not a comment'  # comment", "quoted # not a comment"),
        ('A="double"', "double"),
        ("A=has#hash", "has#hash"),
        ("A=", None),
        ("A=   # only a comment", None),
        ("# A=1", None),
        ("not a setting", None),
    ],
)
def test_plt_02_env_file_lines(
    script: ModuleType, tmp_path: Path, line: str, value: str | None
) -> None:
    from dotenv import dotenv_values

    file = tmp_path / ".env"
    file.write_text(line + "\n")
    assert script.read_env_file(file).get("A") == value
    if "=" in line:  # the library the API uses must agree
        assert (dotenv_values(file).get("A") or None) == value


@pytest.mark.parametrize("value", ["prod", " PROD "])
def test_plt_02_it_refuses_production(script: ModuleType, tmp_path: Path, value: str) -> None:
    with pytest.raises(script.Problem, match="not made for production"):
        script.settings_for({"TRUSTGRID_ENV": value})
    assert not (tmp_path / "data").exists()


def test_plt_02_run_before_setup_says_what_to_do(
    script: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert script.main(["run"]) == 1
    said = capsys.readouterr().err
    assert "make setup" in said
    assert "uv run scripts/trustgrid.py setup" in said


def test_plt_02_a_missing_program_is_named_with_its_address(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(script.shutil, "which", lambda *a, **k: None)
    assert script.main(["setup"]) == 1
    assert "uv is not installed (see https://docs.astral.sh/uv/)" in capsys.readouterr().err
    with pytest.raises(script.Problem, match=r"node is not installed \(see https://nodejs"):
        script.find_node()


@pytest.mark.parametrize(
    ("version", "good"),
    [
        ("v20.19.0", True),
        ("v20.18.3", False),
        ("v21.9.0", False),
        ("v22.11.0", False),
        ("v22.12.0", True),
        ("v24.1.0", True),
        ("v16.20.2", False),
        ("nonsense", False),
    ],
)
def test_plt_02_the_node_version_is_checked(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch, version: str, good: bool
) -> None:
    def answer(*args: Any, **options: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, version + "\n", "")

    monkeypatch.setattr(script, "find_program", lambda name: f"/tools/{name}")
    monkeypatch.setattr(script.subprocess, "run", answer)
    if good:
        assert script.find_node() == "/tools/node"
    else:
        with pytest.raises(script.Problem, match="too old"):
            script.find_node()


def test_plt_02_setup_installs_exactly_what_the_lock_files_say(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checked without running it: these tests install nothing."""
    ran: list[tuple[list[str], str]] = []

    def record(command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        ran.append((command, options["cwd"].name))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(script, "find_program", lambda name: f"/tools/{name}")
    monkeypatch.setattr(script, "find_node", lambda: "/tools/node")
    monkeypatch.setattr(script.subprocess, "run", record)
    assert script.main(["setup"]) == 0
    assert [folder for _, folder in ran] == ["backend", "frontend"]
    assert ran[0][0][1:] == ["sync", "--locked", "--python", "3.12"]
    assert ran[1][0][1] == "ci"
    assert script.main(["setup", "--browser"]) == 0
    assert "playwright" in ran[-1][0]


def test_plt_02_setup_stops_at_the_first_failure(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ran: list[list[str]] = []

    def fail(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        ran.append(command)
        return subprocess.CompletedProcess(command, 2)

    monkeypatch.setattr(script, "find_program", lambda name: f"/tools/{name}")
    monkeypatch.setattr(script, "find_node", lambda: "/tools/node")
    monkeypatch.setattr(script.subprocess, "run", fail)
    assert script.main(["setup"]) == 1
    assert len(ran) == 1
    assert "That step failed" in capsys.readouterr().err


def test_plt_02_ports_in_use_are_seen_on_both_kinds_of_address(script: ModuleType) -> None:
    port = free_ports(1)[0]
    assert not script.port_is_taken(port)
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family) as other:
            try:
                other.bind((address, port))
            except OSError:  # a machine without IPv6
                continue
            other.listen()
            assert script.port_is_taken(port)


@pytest.mark.parametrize("value", ["80", "0", "70000", "abc", "-1", "8000; ls"])
def test_plt_02_a_senseless_port_is_refused(
    script: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    value: str,
) -> None:
    monkeypatch.setenv("TRUSTGRID_API_PORT", value)
    with pytest.raises(SystemExit) as caught:
        script.main(["run"])
    assert caught.value.code == 2
    assert "is not a port from 1024 to 65535" in capsys.readouterr().err


def test_plt_02_one_port_for_both_is_refused(script: ModuleType) -> None:
    with pytest.raises(script.Problem, match="two different ports"):
        script.check_ports(20001, 20001)


def test_plt_02_an_answer_that_is_not_ours_is_not_healthy(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    ours = '{"status": "ok", "data_mode": "demo"}'
    for body, healthy in (
        (ours, True),
        ('{"status": "ok"}', False),
        ("<html>", False),
        ("[]", False),
    ):
        monkeypatch.setattr(script, "fetch", lambda url, body=body: body)
        assert script.api_is_healthy("http://127.0.0.1:1") is healthy
    monkeypatch.setattr(script, "fetch", lambda url: None)
    assert not script.api_is_healthy("http://127.0.0.1:1")
