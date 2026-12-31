# /// script
# requires-python = "==3.12.*"
# ///
"""Set up and run TRUSTGRID on one computer (PLT-02). Works the same on Linux, macOS and Windows.

    uv run scripts/trustgrid.py setup         install what the project needs (needs internet, once)
    uv run scripts/trustgrid.py run --demo    load the demo data, then start the API and the web app
    uv run scripts/trustgrid.py run           start both without loading anything
    uv run scripts/trustgrid.py demo          load the demo data only
    uv run scripts/trustgrid.py create-user --email you@example.com --role admin
    uv run scripts/trustgrid.py unlock-user --email you@example.com   after too many wrong passwords
    uv run scripts/trustgrid.py set-password --email you@example.com  give an account a new password

With make: `make setup`, `make run`, `make run DEMO=1`, `make demo`, `make create-user`,
`make unlock-user EMAIL=...`, `make set-password EMAIL=...`.
Only the standard library is used, because this runs before anything is installed.
"""

import argparse
import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from types import FrameType
from typing import IO, Any

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
API_PORT = 8000
UI_PORT = 5173
HEALTHY_WITHIN = 120  # seconds, acceptance test PLT-02-T01
STOP_WITHIN = 15  # seconds a server gets to finish its work before it is killed
MIN_SECRET_LENGTH = 32  # the API refuses anything shorter
OLDEST_NODE = ((20, 19), (22, 12))  # what the web build tool needs: 20.19 or later 20s, or 22.12
DEMO_ADMIN = "admin@demo.test"


class Problem(Exception):
    """Something the person can fix. The message says how, and is shown without a traceback."""


def say(text: str = "") -> None:
    with contextlib.suppress(OSError):  # the window may be closed, and there is still work to do
        print(text, flush=True)


# --- Settings -------------------------------------------------------------------------------------


def read_env_file(path: Path) -> dict[str, str]:
    """The values of a .env file, read as the API reads them. Blank values are left out."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)", line)
        if not match:
            continue
        value = match[2].strip()
        if value[:1] in ("'", '"') and value.find(value[0], 1) > 0:
            value = value[1 : value.find(value[0], 1)]
        else:
            value = re.split(r"(?:^|\s)#", value, maxsplit=1)[0].strip()
        if value:
            values[match[1]] = value
    return values


def private_folder(path: Path) -> Path:
    """The folder, made readable by its owner only when it is new or is the project's own."""
    new = not path.exists()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if new or path == ROOT / "data":
        path.chmod(0o700)
    return path


def read_or_make_secret(path: Path) -> str:
    """The key that signs sign-ins. Made once, kept in a file only its owner can read, never shown.
    Whoever creates the file writes it; anyone who comes second waits for it and reads it."""
    try:
        handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(handle, "w", encoding="ascii") as file:
            file.write(secrets.token_urlsafe(48) + "\n")
    for _ in range(20):
        value = path.read_text(encoding="utf-8").strip()
        if len(value) >= MIN_SECRET_LENGTH:
            if not WINDOWS and path.stat().st_mode & 0o077:
                path.chmod(0o600)
            return value
        time.sleep(0.05)
    raise Problem(
        f"The secret file {path} is damaged (too short). Delete it to get a new one. "
        "Everybody then signs in again and sets up their authenticator app again."
    )


def settings_for(
    environ: Mapping[str, str], *, starts_server: bool = True
) -> tuple[dict[str, str], Path]:
    """The environment for the API and its tools, and the data folder.

    What is set in the environment wins, then the .env file, then a value made here."""
    from_file = read_env_file(ROOT / ".env")

    def value(name: str) -> str | None:
        return environ.get(name) or from_file.get(name)

    production = (value("TRUSTGRID_ENV") or "dev").strip().lower() == "prod"
    if production and starts_server:
        raise Problem(
            "This starts a development server, which is not made for production. "
            "Set TRUSTGRID_ENV to dev, or leave it out."
        )
    env = dict(environ)
    data_dir = (ROOT / (value("TRUSTGRID_DATA_DIR") or "data")).resolve()
    private_folder(data_dir)
    env["TRUSTGRID_DATA_DIR"] = str(data_dir)
    env["TRUSTGRID_DB_URL"] = (
        value("TRUSTGRID_DB_URL") or f"sqlite:///{(data_dir / 'trustgrid.db').as_posix()}"
    )
    env["TRUSTGRID_JWT_SECRET"] = value("TRUSTGRID_JWT_SECRET") or read_or_make_secret(
        data_dir / "jwt-secret"
    )
    env["PYTHONUTF8"] = "1"  # Windows would otherwise read our files in its own encoding
    return env, data_dir


# --- Programs -------------------------------------------------------------------------------------


def find_program(name: str) -> str:
    """The project's own copy if there is one, otherwise the one that is installed."""
    folders = (ROOT / ".tools" / "bin", ROOT / ".tools" / "node" / "bin")
    for folder in folders:
        found = shutil.which(name, path=str(folder))
        if found:
            return found
    found = shutil.which(name)
    if not found:
        where = {"uv": "https://docs.astral.sh/uv/"}.get(name, "https://nodejs.org/")
        raise Problem(f"{name} is not installed (see {where}). docs/LAPTOP-SETUP.md has the steps.")
    return found


def find_node() -> str:
    node = find_program("node")
    asked = subprocess.run([node, "--version"], capture_output=True, text=True, check=False)  # noqa: S603
    text = asked.stdout
    match = re.match(r"v(\d+)\.(\d+)", text)
    have = (int(match[1]), int(match[2])) if match else (0, 0)
    old, new = OLDEST_NODE
    if not (have >= new or (have[0] == old[0] and have >= old)):
        raise Problem(
            f"Node.js {text.strip() or '(unknown version)'} is too old: version 22.12 or later is "
            "needed (or 20.19 or later in the 20 series). See docs/LAPTOP-SETUP.md."
        )
    return node


def backend_python() -> Path:
    return ROOT / "backend" / ".venv" / ("Scripts/python.exe" if WINDOWS else "bin/python")


def vite_script() -> Path:
    return ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js"


def need_setup(*files: Path) -> None:
    if not all(file.exists() for file in files):
        raise Problem(
            "The project is not set up yet. Run `make setup`, or without make "
            "`uv run scripts/trustgrid.py setup`."
        )


def backend(env: Mapping[str, str], *args: str, **options: Any) -> subprocess.CompletedProcess[str]:
    """Run a module of the product and wait for it."""
    need_setup(backend_python())
    command = [str(backend_python()), "-m", *args]
    return subprocess.run(command, cwd=ROOT, env=env, text=True, check=False, **options)  # noqa: S603


def migrate(env: Mapping[str, str]) -> None:
    done = backend(env, "trustgrid.db.migrate", "upgrade", capture_output=True, encoding="utf-8")
    if done.returncode:
        raise Problem("The tables could not be created:\n" + last_lines(done.stderr))


def last_lines(text: str, count: int = 15) -> str:
    return "\n".join(f"    {line}" for line in text.strip().splitlines()[-count:])


# --- Demo data and accounts -----------------------------------------------------------------------


def accounts(env: Mapping[str, str]) -> set[str] | None:
    """The sign-in addresses in the database, or None if it is not a file we can look into."""
    url = env["TRUSTGRID_DB_URL"]
    if not url.startswith("sqlite:///"):
        return None
    file = (ROOT / url.removeprefix("sqlite:///")).resolve()
    try:
        with contextlib.closing(sqlite3.connect(f"{file.as_uri()}?mode=ro", uri=True)) as database:
            return {row[0] for row in database.execute("SELECT email FROM users")}
    except sqlite3.Error:
        return None


def load_demo(env: Mapping[str, str], profile: str, seed: int = 42) -> None:
    migrate(env)
    say("Loading the demo data (synthetic). This takes a minute or two ...")
    began = time.monotonic()
    extra = ["--seed", str(seed), "--profile", profile]
    done = backend(env, "trustgrid.datagen", "demo", *extra, capture_output=True, encoding="utf-8")
    if done.returncode:
        raise Problem("The demo was not loaded:\n" + last_lines(done.stderr or done.stdout))
    marker = done.stdout.find("Demo loaded:")
    say(done.stdout[max(marker, 0) :].rstrip())
    say(f"Loaded in {time.monotonic() - began:.0f} seconds.")


# --- Ports and health -----------------------------------------------------------------------------

# A company proxy set in the environment must not be asked for an address on this computer.
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(url: str) -> str | None:
    """The body of a page that answers 200, or None."""
    try:
        with _direct.open(url, timeout=5) as response:
            body: bytes = response.read(1_000_000)
            return body.decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def api_is_healthy(base: str) -> bool:
    try:
        body = json.loads(fetch(f"{base}/api/v1/health") or "")
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("status") == "ok" and "data_mode" in body


def port_is_taken(port: int) -> bool:
    """True if something listens there. `localhost` can mean either address, so both are asked."""
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with contextlib.suppress(OSError), socket.socket(family) as probe:
            probe.settimeout(1)
            if probe.connect_ex((address, port)) == 0:
                return True
    with socket.socket(socket.AF_INET) as probe:
        if not WINDOWS:  # there the option means something else: sharing a port in use
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return True
    return False


def check_ports(api_port: int, ui_port: int) -> None:
    if api_port == ui_port:
        raise Problem("The API and the web app need two different ports.")
    for port, what, name in ((api_port, "the API", "api"), (ui_port, "the web app", "ui")):
        if not port_is_taken(port):
            continue
        who, other = "another program", port + 100
        if api_is_healthy(f"http://127.0.0.1:{port}"):
            who = "TRUSTGRID itself, started earlier"
        raise Problem(
            f"Port {port}, needed for {what}, is in use by {who}. Stop it, or choose another port: "
            f"add `--{name}-port {other}` (with make: `TRUSTGRID_{name.upper()}_PORT={other}`)."
        )


@contextlib.contextmanager
def only_one(data_dir: Path) -> Iterator[None]:
    """Two servers on one database would close each other's playbook runs, so the second stops."""
    with open(data_dir / "run.lock", "a+b") as file:
        try:
            if WINDOWS:
                import msvcrt

                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
            else:
                import fcntl

                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Problem(
                f"TRUSTGRID is already running with the data folder {data_dir}. "
                "Stop it with Ctrl-C in its window."
            ) from None
        yield  # the lock ends with this process, however it ends


# --- The two servers ------------------------------------------------------------------------------


class Server:
    """One server in a process group of its own, so that Ctrl-C reaches only this script, which
    then stops both in order."""

    def __init__(self, name: str, command: list[str], cwd: Path, env: Mapping[str, str], log: Path):
        self.name, self.log = name, log
        options: dict[str, Any] = {"start_new_session": True}
        if WINDOWS:
            options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}  # type: ignore[attr-defined]
        with open_private(log) as output:
            self.process = subprocess.Popen(  # noqa: S603
                command,
                cwd=cwd,
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                **options,
            )

    def check(self) -> None:
        if self.process.poll() is not None:
            text = self.log.read_text(encoding="utf-8", errors="replace")
            raise Problem(
                f"{self.name} stopped (exit code {self.process.returncode}). "
                f"The end of {self.log}:\n{last_lines(text)}"
            )

    def _signal(self, *, hard: bool) -> None:
        with contextlib.suppress(OSError):
            if not WINDOWS:
                os.killpg(self.process.pid, signal.SIGKILL if hard else signal.SIGTERM)
            elif hard:
                self.process.kill()
            else:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]

    def stop(self) -> None:
        self._signal(hard=False)
        try:
            self.process.wait(STOP_WITHIN)
        except subprocess.TimeoutExpired:
            say(f"{self.name} did not stop in {STOP_WITHIN} seconds, so it was ended.")
        self._signal(hard=True)  # also anything the server itself had started
        self.process.wait()


def open_private(path: Path) -> IO[bytes]:
    """An empty file that only its owner can read."""
    path.unlink(missing_ok=True)
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb")


class Stop:
    """Whether a signal asked to stop. The handler only sets a flag. An exception could come between
    starting a server and remembering it, and a threading.Event can lock up when the signal comes
    while the same thread waits on it."""

    asked = False


def _on_signal(_number: int, _frame: FrameType | None) -> None:
    Stop.asked = True


def wait_unless_stopped(seconds: float) -> bool:
    """True if it is time to stop. A signal does not cut a sleep short, so the sleeps are short."""
    until = time.monotonic() + seconds
    while not Stop.asked and time.monotonic() < until:
        time.sleep(0.1)
    return Stop.asked


def _handle_signals(handler: Any) -> None:
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), handler)


def wait_until_healthy(servers: list[Server], api: str, ui: str) -> None:
    deadline = time.monotonic() + HEALTHY_WITHIN
    while time.monotonic() < deadline and not Stop.asked:
        for server in servers:
            server.check()
        # The last question goes through the web app to the API, as the browser does it.
        if api_is_healthy(api) and 'id="root"' in (fetch(ui + "/") or "") and api_is_healthy(ui):
            return
        wait_unless_stopped(0.2)
    if Stop.asked:
        return
    logs = " and ".join(str(server.log) for server in servers)
    raise Problem(f"Not ready after {HEALTHY_WITHIN} seconds. The logs are {logs}.")


def run(args: argparse.Namespace) -> None:
    env, data_dir = settings_for(os.environ)
    need_setup(backend_python(), vite_script())
    node = find_node()
    check_ports(args.api_port, args.ui_port)
    logs = private_folder(data_dir / "logs")
    if args.ui_port != UI_PORT:
        written = {**read_env_file(ROOT / ".env"), **os.environ}
        address = f"http://localhost:{args.ui_port}"
        for name, value in (
            ("TRUSTGRID_ALLOWED_ORIGINS", address),
            ("TRUSTGRID_SSO_REDIRECT_URI", f"{address}/sso/callback"),
        ):
            if not written.get(name):
                env[name] = value
    if args.demo:
        # Playbooks then act on the simulated systems once a person approves. Real systems need
        # settings of their own, which stay off.
        chosen = env.get("TRUSTGRID_ACTION_MODE") or read_env_file(ROOT / ".env").get(
            "TRUSTGRID_ACTION_MODE"
        )
        env["TRUSTGRID_ACTION_MODE"] = chosen or "approval"

    with only_one(data_dir):
        migrate(env)
        if args.demo:
            if DEMO_ADMIN in (accounts(env) or ()):
                say("The demo data is already loaded.")
            else:
                load_demo(env, args.profile)
        api, ui = f"http://127.0.0.1:{args.api_port}", f"http://127.0.0.1:{args.ui_port}"
        servers: list[Server] = []
        _handle_signals(_on_signal)
        try:
            say("Starting the API and the web app ...")
            # Without the option, any program here could name a false address in X-Forwarded-For and
            # so pass the limit on requests per address.
            uvicorn = ["-m", "uvicorn", "--no-proxy-headers", "--no-server-header", "--factory"]
            uvicorn.append("trustgrid.api.app:create_app")
            place = ["--host", "127.0.0.1", "--port"]
            servers.append(
                Server(
                    "The API",
                    [str(backend_python()), *uvicorn, *place, str(args.api_port)],
                    ROOT,
                    env,
                    logs / "api.log",
                )
            )
            servers.append(
                Server(
                    "The web app",
                    [node, str(vite_script()), *place, str(args.ui_port), "--strictPort"],
                    ROOT / "frontend",
                    # The web server has no use for the secret.
                    {k: v for k, v in env.items() if k != "TRUSTGRID_JWT_SECRET"}
                    | {"TRUSTGRID_API": api},
                    logs / "ui.log",
                )
            )
            wait_until_healthy(servers, api, ui)
            if not Stop.asked:
                show_address(args, env, logs)
            while not wait_unless_stopped(1):
                for server in servers:
                    server.check()
            say("\nStopping ...")
        finally:
            for server in reversed(servers):
                server.stop()
        say("Stopped.")


def show_address(args: argparse.Namespace, env: Mapping[str, str], logs: Path) -> None:
    say()
    say("TRUSTGRID is ready.")
    say(f"  Open      http://localhost:{args.ui_port}")
    say(f"  API docs  http://localhost:{args.api_port}/docs")
    say(f"  Logs      {logs}")
    known = accounts(env)
    if known is not None and DEMO_ADMIN in known:
        say(f"  Sign in   {DEMO_ADMIN} (the password and the other accounts are in README.md)")
    elif known is not None and not known:
        say("  Sign in   there is no account yet. For the demo: stop this, then `make run DEMO=1`.")
        say("            For an empty start, in a second window:")
        say("            `make create-user EMAIL=you@example.com ROLE=admin`")
    say("Press Ctrl-C to stop.")


# --- Commands -------------------------------------------------------------------------------------


def setup(args: argparse.Namespace) -> None:
    uv, node, npm = find_program("uv"), find_node(), find_program("npm.cmd" if WINDOWS else "npm")
    env = dict(os.environ)
    env["PATH"] = str(Path(node).parent) + os.pathsep + env.get("PATH", "")
    env.pop("VIRTUAL_ENV", None)  # the one uv made for this script, not the project's
    env["npm_config_update_notifier"] = "false"  # its advice has nothing to do with this project
    steps = [
        ([uv, "sync", "--locked", "--python", "3.12"], ROOT / "backend"),
        ([npm, "ci", "--legacy-peer-deps", "--no-audit", "--no-fund"], ROOT / "frontend"),
    ]
    if args.browser:
        browser = [npm, "exec", "--", "playwright", "install", "chromium-headless-shell"]
        steps.append((browser, ROOT / "frontend"))
    for command, folder in steps:
        say(f"In {folder.name}: {' '.join([Path(command[0]).stem, *command[1:]])}")
        if subprocess.run(command, cwd=folder, env=env, check=False).returncode:  # noqa: S603
            raise Problem(f"That step failed (in {folder}). The lines above say why.")
    say("Ready. Next: `make run DEMO=1`, or without make `uv run scripts/trustgrid.py run --demo`.")


def demo(args: argparse.Namespace) -> None:
    env, _ = settings_for(os.environ)
    load_demo(env, args.profile, args.seed)


def create_user(args: argparse.Namespace) -> None:
    env, _ = settings_for(os.environ)
    migrate(env)
    done = backend(env, "trustgrid.cli", "create-user", "--email", args.email, "--role", args.role)
    if done.returncode:
        raise Problem("The account was not created.")


def for_an_account(command: str) -> Callable[[argparse.Namespace], None]:
    """A command about an account that exists. In production too: it starts no server there."""

    def action(args: argparse.Namespace) -> None:
        env, _ = settings_for(os.environ, starts_server=False)
        if backend(env, "trustgrid.cli", command, "--email", args.email).returncode:
            raise Problem("Nothing was changed.")

    return action


def demo_size(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--profile",
        choices=["small", "medium", "large"],
        default=os.environ.get("TRUSTGRID_DEMO_PROFILE") or "medium",
        help="how much demo data (default medium)",
    )


def port_number(text: str) -> int:
    if not text.isdigit() or not 1024 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port from 1024 to 65535")
    return int(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustgrid.py", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    one = commands.add_parser("setup", help="install what the project needs")
    one.add_argument("--browser", action="store_true", help="also the browser for `make e2e`")
    one.set_defaults(action=setup)

    one = commands.add_parser("run", help="start the API and the web app; Ctrl-C stops both")
    one.add_argument("--demo", action="store_true", help="load the demo data first, once")
    for option, variable, default in (
        ("--api-port", "TRUSTGRID_API_PORT", API_PORT),
        ("--ui-port", "TRUSTGRID_UI_PORT", UI_PORT),
    ):
        # A default given as text goes through port_number too.
        text = os.environ.get(variable) or str(default)
        one.add_argument(option, type=port_number, default=text, help=f"default {default}")
    demo_size(one)
    one.set_defaults(action=run)

    one = commands.add_parser("demo", help="load the demo data")
    one.add_argument("--seed", type=int, default=42)
    demo_size(one)
    one.set_defaults(action=demo)

    one = commands.add_parser("create-user", help="make an account; asks for the password")
    one.add_argument("--email", required=True)
    one.add_argument("--role", default="viewer")
    one.set_defaults(action=create_user)

    one = commands.add_parser("unlock-user", help="let somebody sign in after wrong passwords")
    one.add_argument("--email", required=True)
    one.set_defaults(action=for_an_account("unlock-user"))

    one = commands.add_parser("set-password", help="give an account a new password; asks for it")
    one.add_argument("--email", required=True)
    one.set_defaults(action=for_an_account("set-password"))

    args = parser.parse_args(argv)
    try:
        args.action(args)
    except Problem as problem:
        print(f"error: {problem}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        say("\nStopped.")
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
