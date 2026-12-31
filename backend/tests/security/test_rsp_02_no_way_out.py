"""RSP-02: containment reaches simulated systems only. No code in response/ can open a connection,
start a process or run text as code.

RSP-10 is the one reason for an exception: the connections to real systems, which are off by
default. FOR_REAL_SYSTEMS lists each file and each import it may have for that, one by one. An
import that is not in the list fails, and so does an entry that is no longer needed."""

import ast
import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import trustgrid.response
from helpers import make_app
from incident_helpers import API, NOW, machine_login, sign_in
from live_helpers import CREDENTIALS, DISABLE, LOGIN, SETTINGS, ada_events
from response_helpers import T, act, ask, incident, playbook, targets, write
from trustgrid.auth.secret_box import box_from_settings
from trustgrid.db.models import LiveConnectionRecord
from trustgrid.db.session import session_scope
from trustgrid.response.live.http import Line, send
from trustgrid.response.live.systems import System
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

FOLDER = Path(trustgrid.response.__file__).parent
DB = FOLDER.parent / "db"
FILES = sorted([*FOLDER.rglob("*.py"), DB / "response_repository.py", DB / "live_repository.py"])
# Modules that reach the network, the shell, or code by its name.
OUTSIDE = {
    "asyncio", "code", "ctypes", "ftplib", "http", "httpx", "httpx2", "importlib",
    "multiprocessing", "os", "paramiko", "pickle", "pty", "requests", "runpy", "shutil",
    "signal", "smtplib", "socket", "socketserver", "ssl", "subprocess", "sys", "telnetlib",
    "urllib", "webbrowser", "xmlrpc",
}  # fmt: skip
CODE = {"eval", "exec", "compile", "__import__", "open", "input"}
ALLOWED_OF_OURS = {  # what of the product it uses; the collectors, which can call out, are not
    "api", "audit", "core", "db", "detect", "identity", "incidents", "response", "schemas",
}  # fmt: skip


THE_NETWORK = {"http.client", "socket", "ssl"}
FOR_REAL_SYSTEMS = {
    "response/live/http.py": {*THE_NETWORK, "urllib.parse", "trustgrid.collect.http"},
    "response/live/aws.py": {"urllib.parse", "trustgrid.collect.http"},
    "response/live/entra.py": {"urllib.parse", "trustgrid.collect.http"},
    "response/live/okta.py": {"urllib.parse", "trustgrid.collect.http"},
    "response/live/systems.py": {"trustgrid.collect.http"},
    "response/live/side.py": {"trustgrid.auth.secret_box"},
    "response/live/connections.py": {
        "trustgrid.auth.secret_box",
        "trustgrid.guided",  # only the id of the demo's organization, which gets none
    },
    "response/worker.py": {"trustgrid.settings.service"},  # are the protected accounts known yet
}


def name_of(path: Path) -> str:
    return path.relative_to(FOLDER.parent).as_posix()


def imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: write the whole name of what is imported"
            found.add(node.module or "")
            found |= {f"{node.module}.{alias.name}" for alias in node.names}
    return found


def leads_outside(name: str) -> bool:
    parts = name.split(".")
    if parts[0] != "trustgrid":
        return parts[0] in OUTSIDE
    return len(parts) > 1 and (parts[1] not in ALLOWED_OF_OURS or parts[1:3] == ["core", "network"])


@pytest.mark.parametrize("path", FILES, ids=name_of)
def test_rsp_02_no_code_path_leaves_the_program(path: Path) -> None:
    allowed = FOR_REAL_SYSTEMS.get(name_of(path), set())
    outside = {name for name in imports(path) if leads_outside(name)}
    # What is taken from an allowed module comes with it: `from urllib.parse import quote`.
    found = {name for name in outside if name.rpartition(".")[0] not in outside}
    assert found - allowed == set(), f"{name_of(path)} imports what is not in the list"
    assert allowed - found == set(), f"{name_of(path)} no longer needs this: take it off the list"
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in CODE, f"{path.name} calls {node.func.id}"


def test_rsp_10_the_list_names_files_that_exist_and_one_that_opens_connections() -> None:
    assert set(FOR_REAL_SYSTEMS) <= {name_of(path) for path in FILES}
    with_network = {name for name, allowed in FOR_REAL_SYSTEMS.items() if allowed & THE_NETWORK}
    assert with_network == {"response/live/http.py"}


@pytest.mark.parametrize("name", ["adapters.py", "simulated.py", "accounts.py", "calls.py"])
def test_rsp_10_the_simulated_side_knows_nothing_of_the_real_one(name: str) -> None:
    found = imports(FOLDER / name)
    assert not [n for n in found if n.startswith("trustgrid.response.live")]


def test_rsp_02_nothing_goes_out_while_playbooks_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = make_app(action_mode="approval", playbooks_dir=tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", "svc-sync"), ("grant", "g-1"), ("key", "k-1"),
                ("host", "ws-1"), ("address", "203.0.113.9"))  # fmt: skip
        case = incident(app, machine_login(T, src_ip="203.0.113.9", device_id="ws-1"))
        tried: list[str] = []

        def refuse(name: str) -> Any:
            def tries(*_: Any, **__: Any) -> Any:
                tried.append(name)
                raise AssertionError(f"{name} was used")

            return tries

        monkeypatch.setattr(socket.socket, "connect", refuse("connect"))
        monkeypatch.setattr(socket.socket, "sendto", refuse("sendto"))
        monkeypatch.setattr(socket, "getaddrinfo", refuse("getaddrinfo"))
        monkeypatch.setattr(subprocess, "Popen", refuse("Popen"))
        monkeypatch.setattr("os.system", refuse("system"))
        for n in range(1, 7):
            dry = ask(client, admin, case, f"PB-00{n}", dry_run=True)
            assert dry["status"] == "done"
            run = ask(client, admin, case, f"PB-00{n}")
            done = act(client, admin, run["id"], "approve")
            assert done["status"] == "done"
            if done["can_roll_back"]:
                act(client, admin, run["id"], "rollback")
        assert tried == []


OFF = [
    pytest.param({}, id="default"),
    pytest.param({"enable_live_actions": True}, id="only-live-actions"),
    pytest.param({"allow_external_calls": True}, id="only-outside-calls"),
]
BOTH = {"enable_live_actions": True, "allow_external_calls": True}


@pytest.mark.parametrize("switches", [*OFF, pytest.param(BOTH, id="both")])
def test_rsp_10_without_both_switches_no_real_system_is_even_prepared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switches: dict[str, bool]
) -> None:
    """With an enabled connection stored, and the way out that production uses. `both` shows that
    this would notice: there the first name is looked up."""
    write(tmp_path, playbook(DISABLE))
    app = make_app(action_mode="approval", playbooks_dir=tmp_path, **switches)
    runtime_of(app).live.send = send
    tried: list[str] = []

    def note(name: str, error: type[Exception] | None = None) -> Any:
        def tries(*_: Any, **__: Any) -> None:
            tried.append(name)
            if error is not None:
                raise error(name)

        return tries

    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        targets(app, ("account", LOGIN))
        case = incident(app, ada_events())
        with session_scope(app.state.session_factory) as session:
            sealed = box_from_settings(app.state.settings).seal(json.dumps(CREDENTIALS["entra"]))
            session.add(
                LiveConnectionRecord(
                    id="c-1", organization_id=DEFAULT, kind="entra", name="Test", enabled=True,
                    settings=SETTINGS["entra"], credential_sealed=sealed, checked_at=NOW,
                    created_by="a@b.example", created_at=NOW,
                )
            )  # fmt: skip
        monkeypatch.setattr(System, "__init__", note("a real system"))
        monkeypatch.setattr(Line, "__init__", note("a line to one"))
        if switches == BOTH:
            monkeypatch.undo()
        monkeypatch.setattr(socket.socket, "connect", note("connect", OSError))
        monkeypatch.setattr(socket, "getaddrinfo", note("getaddrinfo", OSError))
        # Simulated: a dry run, and one that is approved, done and undone.
        assert ask(client, admin, case, dry_run=True)["status"] == "done"
        waiting = ask(client, admin, case)
        assert act(client, admin, waiting["id"], "approve")["status"] == "done"
        act(client, admin, waiting["id"], "rollback")
        assert tried == []
        # And on the real systems.
        for dry_run in (True, False):
            body = {"incident_id": case, "dry_run": dry_run, "live": True}
            answer = client.post(f"{API}/playbooks/T-1/run", json=body, headers=admin)
            if switches != BOTH:
                assert answer.status_code == 409, answer.text
        client.post(f"{API}/live-connections/c-1/check", headers=admin)
    assert ("getaddrinfo" in tried) is (switches == BOTH)
    if switches != BOTH:
        assert tried == []


def test_rsp_04_only_the_demo_may_leave_the_audit_log_out() -> None:
    package = FOLDER.parent
    users = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if "response.trail import" in (text := path.read_text()) and "made_up" in text
    }
    assert users == {"datagen/demo_response.py"}
