"""PLT-02: one command starts everything, and one key press stops it.

These tests start real servers, with what `make setup` installed. They install nothing.
"""

import contextlib
import json
import os
import signal
import socket
import stat
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from script_helpers import PROJECT, Running, can_run, free_ports, is_listening, throwaway_env
from script_helpers import request as ask

WHY_NOT = can_run()
pytestmark = pytest.mark.skipif(WHY_NOT is not None, reason=str(WHY_NOT))

PASSWORD = "a-long-enough-Passw0rd-for-tests"
Start = Callable[..., Running]


@pytest.fixture
def ports() -> list[int]:
    return free_ports()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"  # not there yet: a clean start has to make it


@pytest.fixture
def env(data_dir: Path, ports: list[int]) -> dict[str, str]:
    return throwaway_env(data_dir, ports)


@pytest.fixture
def start(env: dict[str, str], tmp_path: Path) -> Iterator[Start]:
    started: list[Running] = []

    def _start(*command: str, **changes: str) -> Running:
        output = tmp_path / f"output-{len(started)}.txt"
        started.append(Running(list(command or ("make", "run")), {**env, **changes}, output))
        return started[-1]

    yield _start
    for one in started:
        one.end()


def _make(env: dict[str, str], *args: str, typed: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["make", *args],  # noqa: S607
        cwd=PROJECT,
        env=env,
        input=typed,
        capture_output=True,
        text=True,
        timeout=110,
        check=False,
    )


def _all_closed(ports: list[int]) -> bool:
    for _ in range(50):
        if not any(is_listening(port) for port in ports):
            return True
        time.sleep(0.1)
    return False


def test_plt_02_t01_run_starts_healthy_and_ctrl_c_stops_both(
    start: Start, env: dict[str, str], data_dir: Path, ports: list[int]
) -> None:
    api, ui = ports
    running = start()
    seconds = running.wait_for("TRUSTGRID is ready", 120)
    print(f"ready after {seconds:.1f} s, load {os.getloadavg()[0]:.1f}")

    status, body = ask(f"http://127.0.0.1:{api}/api/v1/health")
    assert (status, json.loads(body)["status"]) == (200, "ok")
    status, page = ask(f"http://127.0.0.1:{ui}/")
    assert status == 200
    assert '<div id="root">' in page
    assert ask(f"http://127.0.0.1:{ui}/api/v1/health")[0] == 200  # as the browser asks it
    assert f"http://localhost:{ui}" in running.text()
    assert "there is no account yet" in running.text()  # a stranger must learn how to get in

    secret_file = data_dir / "jwt-secret"
    secret = secret_file.read_text().strip()
    assert len(secret) >= 32
    assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
    logs = sorted((data_dir / "logs").iterdir())
    assert [log.name for log in logs] == ["api.log", "ui.log"]
    for log in logs:
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        assert secret not in log.read_text()
    assert secret not in running.text()

    running.press_ctrl_c()
    assert "Stopped." in running.text()
    assert _all_closed(ports)

    # The next start uses the same secret, so nobody is signed out by a restart.
    again = start()
    again.wait_for("TRUSTGRID is ready", 120)
    assert secret_file.read_text().strip() == secret


def test_plt_02_t02_seed_loads_demo_data_while_it_runs(
    start: Start, env: dict[str, str], ports: list[int]
) -> None:
    api = f"http://127.0.0.1:{ports[0]}/api/v1"
    running = start()
    running.wait_for("TRUSTGRID is ready", 120)
    made = subprocess.run(  # noqa: S603
        [
            str(PROJECT / "backend/.venv/bin/python"),
            *("-m", "trustgrid.cli", "create-user", "--password-stdin"),
            *("--email", "seed-check@demo.test", "--role", "admin"),
        ],
        env=env,
        input=PASSWORD + "\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert made.returncode == 0, made.stderr
    status, body = ask(f"{api}/auth/login", {"email": "seed-check@demo.test", "password": PASSWORD})
    assert status == 200, body
    token = json.loads(body)["access_token"]

    def total() -> int:
        status, body = ask(f"{api}/identities", token=token)
        assert status == 200, body
        return int(json.loads(body)["total"])

    assert total() == 0
    seeded = _make(env, "seed")
    assert seeded.returncode == 0, seeded.stdout + seeded.stderr
    assert "loaded into the database" in seeded.stdout
    assert total() >= 40  # the size of the small profile
    assert ask(f"{api}/health")[0] == 200
    assert running.process.poll() is None


@pytest.mark.parametrize(("which", "what"), [(0, "the API"), (1, "the web app")])
def test_plt_02_a_taken_port_is_named_and_nothing_is_started(
    start: Start, env: dict[str, str], ports: list[int], which: int, what: str
) -> None:
    with socket.socket() as other:
        other.bind(("127.0.0.1", ports[which]))
        other.listen()
        result = _make(env, "run")
    assert result.returncode != 0
    assert f"Port {ports[which]}, needed for {what}, is in use by another program" in result.stderr
    assert f"--{('api', 'ui')[which]}-port {ports[which] + 100}" in result.stderr
    assert "Traceback" not in result.stderr
    assert not is_listening(ports[1 - which])


def test_plt_02_a_second_start_is_refused_and_leaves_the_first_alone(
    start: Start, env: dict[str, str], ports: list[int]
) -> None:
    start().wait_for("TRUSTGRID is ready", 120)

    same_ports = _make(env, "run")
    assert same_ports.returncode != 0
    assert "is in use by TRUSTGRID itself" in same_ports.stderr

    other_api, other_ui = free_ports()
    other = {**env, "TRUSTGRID_API_PORT": str(other_api), "TRUSTGRID_UI_PORT": str(other_ui)}
    same_data = _make(other, "run")
    assert same_data.returncode != 0
    assert "already running with the data folder" in same_data.stderr
    assert not is_listening(other_api)
    assert ask(f"http://127.0.0.1:{ports[1]}/api/v1/health")[0] == 200


def test_plt_02_when_one_server_dies_the_other_is_stopped_and_the_log_is_shown(
    start: Start, ports: list[int]
) -> None:
    running = start()
    running.wait_for("TRUSTGRID is ready", 120)
    found = subprocess.run(  # noqa: S603
        ["pgrep", "-f", f"trustgrid.api.app:create_app .*--port {ports[0]}$"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    (server,) = found.stdout.split()
    os.kill(int(server), signal.SIGKILL)
    assert running.process.wait(60) != 0
    assert "The API stopped (exit code -9)" in running.text()
    assert "The end of" in running.text()
    assert _all_closed(ports)


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_plt_02_closing_the_window_or_ending_the_script_stops_both(
    start: Start, ports: list[int], number: signal.Signals
) -> None:
    running = start("uv", "run", "--quiet", "scripts/trustgrid.py", "run")
    running.wait_for("TRUSTGRID is ready", 120)
    os.killpg(running.process.pid, number)
    running.process.wait(60)
    assert _all_closed(ports)


def test_plt_02_many_signals_at_once_still_stop_both(start: Start, ports: list[int]) -> None:
    """An impatient person presses Ctrl-C again and again, at any moment."""
    running = start()
    running.wait_for("TRUSTGRID is ready", 120)
    for _ in range(300):
        if running.process.poll() is not None:
            break
        with contextlib.suppress(ProcessLookupError):
            os.killpg(running.process.pid, signal.SIGINT)
        time.sleep(0.002)
    running.process.wait(45)
    assert "Stopped." in running.text()
    assert _all_closed(ports)
