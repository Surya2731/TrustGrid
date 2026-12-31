"""PLT-07-T01: the quick start of the README works when a script runs it, word for word.

One step is different: `setup` would download and install every package again. Its programs and
files are checked instead, and that they are the ones the later steps use.
"""

import json
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from script_helpers import PROJECT, Running, can_run, free_ports, is_listening, throwaway_env
from script_helpers import request as ask

WHY_NOT = can_run()
pytestmark = pytest.mark.skipif(WHY_NOT is not None, reason=str(WHY_NOT))

README = (PROJECT / "README.md").read_text(encoding="utf-8")


def _quick_starts() -> list[list[str]]:
    section = README[README.index("## Quick start") : README.index("## Sign in")]
    blocks = re.findall(r"```bash\n(.*?)```", section, re.DOTALL)
    return [[line for line in block.splitlines() if line.strip()] for block in blocks]


def _check_setup(command: list[str], env: dict[str, str]) -> None:
    if command[0] == "make":
        dry = subprocess.run(  # noqa: S603
            [*command, "--dry-run"],
            cwd=PROJECT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry.returncode == 0, dry.stderr
        assert "uv sync" in dry.stdout or "scripts/trustgrid.py setup" in dry.stdout
    else:
        assert command == ["uv", "run", "scripts/trustgrid.py", "setup"]
    # The lock file fits the project file, so the install would do what was tested here.
    locked = subprocess.run(
        ["uv", "lock", "--check"],  # noqa: S607
        cwd=PROJECT / "backend",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert locked.returncode == 0, locked.stderr
    package = json.loads((PROJECT / "frontend/package.json").read_text())
    lock = json.loads((PROJECT / "frontend/package-lock.json").read_text())["packages"][""]
    for kind in ("dependencies", "devDependencies"):
        assert lock[kind] == package[kind]


def test_plt_07_t01_the_readme_has_a_quick_start_for_make_and_without() -> None:
    with_make, without = _quick_starts()
    assert [line.split()[0] for line in with_make] == ["make", "make"]
    assert all(line.startswith("uv run scripts/trustgrid.py ") for line in without)


@pytest.mark.parametrize("which", [0, 1], ids=["make", "without-make"])
def test_plt_07_t01_quick_start_succeeds(tmp_path: Path, which: int) -> None:
    ports = free_ports()
    env = throwaway_env(tmp_path / "data", ports)
    setup, run = (shlex.split(line) for line in _quick_starts()[which])
    _check_setup(setup, env)

    running = Running(run, env, tmp_path / "output.txt")
    try:
        # Longer than the limit for a start: this one also loads three organizations.
        running.wait_for("Press Ctrl-C to stop.", 300)
        # The next section of the README: every account in the table can sign in.
        password = re.search(r"has the password `([^`]+)`", README)
        assert password
        table = README[README.index("| Account |") : README.index("The password is published")]
        accounts = re.findall(r"`([^`\s]+@[^`\s]+)`", table)
        assert len(accounts) == 8
        site = f"http://127.0.0.1:{ports[1]}/api/v1"  # through the web app, as a browser
        for email in accounts:
            status, body = ask(f"{site}/auth/login", {"email": email, "password": password[1]})
            assert status == 200, f"{email}: {body}"
        token = json.loads(body)["access_token"]
        status, body = ask(f"{site}/identities", token=token)
        assert status == 200
        assert json.loads(body)["total"] > 0
        running.press_ctrl_c()
        assert "Stopped." in running.text()
        assert not any(is_listening(port) for port in ports)
    finally:
        running.end()
