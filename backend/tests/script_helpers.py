"""Helpers for the tests of scripts/ (PLT-02, PLT-07). Every run gets free ports and a data folder
of its own, so no test can touch the project's data or a server that someone is using."""

import base64
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

PROJECT = Path(__file__).resolve().parents[2]
NEVER = {8000, 5173, 8791, 8792, 5180, 5181}  # used by people and by the browser tests

# Made-up secrets, one of each kind that scan_secrets.py finds and make_zip.py refuses. Put together
# here, so that this file does not hold what they look for.
RANDOM = "q7Zp2" + "Xv9Lk4" + "Tn8Rw3" + "Bd6Hs1Yf5"
SHORT = "Xk7rT9" + "qLm2Zp"
BODY = "MIIEabcd" * 8
PLANTED = {
    "a private key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + BODY,
    "an AWS access key": "AKIA" + "Q7ZPXV9LKTN8RW3B",
    "a GitHub token": "ghp_" + "Zq7" * 12,
    "a GitLab token": "glpat-" + "aB3" * 7,
    "a Slack token": "xoxb-" + "1234567890-1234567890-" + "aB3" * 6,
    "a Slack webhook address": "https://hooks.slack.com/" + "services/T7Q2/B9K4/" + "aB3" * 8,
    "a signed token": "eyJ" + "a" * 20 + ".eyJ" + "b" * 20 + "." + "c" * 43,
    "a Google API key": "AIza" + "Sy7" * 11 + "ab",
    "a live payment key": "sk_live_" + "aB3" * 8,
    "an AI provider's key": "sk-ant-" + "aB3" * 12,
    "an npm token": "npm_" + "aB3" * 12,
    "a PyPI token": "pypi-" + "aB3" * 20,
    "an Azure storage key": "AccountName=a;AccountKey=" + "aB3/" * 21 + "aB==;EndpointSuffix=x",
    "an encryption key": "TRUSTGRID_MFA_ENCRYPTION_KEY=" + "q7Z-" * 10 + "aB3=",
    "a login in a header": f"Authorization: Bearer {RANDOM}",
    "a login for a machine": f"machine api.example login bob password {SHORT}",
    "a random text given to a name for secrets": f'db_password: str = "{RANDOM}"',
    "a password": f"password: {SHORT}",
    "a password in an address": f"postgresql://trustgrid:{RANDOM}@db.example/x",
}
# Other ways to write some of them.
VARIANTS = [
    ("a private key", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nVersion: 1\n\n" + BODY),
    ("a private key", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n\n" + BODY),
    (
        "a private key",
        "-----BEGIN RSA " + "PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\n"
        "DEK-Info: AES-128-CBC,0A1B2C3D\r\n\r\n" + BODY,
    ),
    (
        "a private key",
        "PuTTY-User-" + "Key-File-3: ssh-ed25519\nEncryption: none\nComment: me\n"
        "Public-Lines: 1\nAAAA\nPrivate-Lines: 1\n" + BODY,
    ),
    ("a login in a header", f"curl -H 'authorization: bearer {RANDOM}'"),
    (
        "a login in a header",
        '"Authorization": "Basic ' + base64.b64encode(f"admin:{SHORT}".encode()).decode() + '"',
    ),
    ("a password", "DB_PASSWORD=" + "v9#Kq!2z@" + "Lm7$Rt5&Xw8"),
    ("a password", "password = '" + "v9#Kq!2z@" + "Lm7'"),
    ("a password in an address", f"redis://app:{SHORT}@cache.example"),
    ("a random text given to a name for secrets", f"client_secret: {RANDOM}"),
    ("a random text given to a name for secrets", f'JWT_SECRET = "{RANDOM}"'),
]


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"script_{name}", PROJECT / f"scripts/{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def free_ports(count: int = 2) -> list[int]:
    held = [socket.socket() for _ in range(count)]
    try:
        for one in held:
            one.bind(("127.0.0.1", 0))
        ports = [int(one.getsockname()[1]) for one in held]
    finally:
        for one in held:
            one.close()
    return free_ports(count) if NEVER & set(ports) else ports


def throwaway_env(data_dir: Path, ports: list[int]) -> dict[str, str]:
    """This process's environment without its TRUSTGRID settings and without make's own."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("TRUSTGRID_", "MAKE", "MFLAGS", "COV_"))
    }
    env["TRUSTGRID_DATA_DIR"] = str(data_dir)
    env["TRUSTGRID_DB_URL"] = f"sqlite:///{data_dir}/trustgrid.db"
    env["TRUSTGRID_API_PORT"], env["TRUSTGRID_UI_PORT"] = (str(p) for p in ports)
    env["PROFILE"] = env["TRUSTGRID_DEMO_PROFILE"] = "small"
    env["PATH"] = os.pathsep.join(
        [str(PROJECT / ".tools/bin"), str(PROJECT / ".tools/node/bin"), env.get("PATH", "")]
    )
    env["UV_OFFLINE"] = "1"  # nothing may be downloaded by a test
    return env


def can_run() -> str | None:
    """Why the servers cannot be started here, or None."""
    if shutil.which("make") is None:
        return "make is not installed"
    if not (PROJECT / "frontend/node_modules/vite").is_dir():
        return "the web app's packages are not installed (make setup)"
    return None


def request(
    url: str, body: dict[str, Any] | None = None, token: str | None = None
) -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode()
    asked = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310
    try:
        with urllib.request.urlopen(asked, timeout=20) as answer:  # noqa: S310
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()
    except (urllib.error.URLError, OSError):
        return 0, ""


def is_listening(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) == 0


class Running:
    """A command that keeps running, in a process group of its own, as in a terminal window."""

    def __init__(self, command: list[str], env: dict[str, str], output: Path) -> None:
        self.output = output
        # If the test run itself is killed, nothing cleans up. This ends what it had started.
        if shutil.which("timeout"):
            command = ["timeout", "--signal=TERM", "400", *command]
        self.began = time.monotonic()
        with output.open("wb") as file:
            self.process = subprocess.Popen(  # noqa: S603
                command,
                cwd=PROJECT,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

    def text(self) -> str:
        return self.output.read_text(encoding="utf-8", errors="replace")

    def wait_for(self, words: str, seconds: float) -> float:
        """Wait until the words are printed. Returns how long that took since the start."""
        while time.monotonic() - self.began < seconds:
            if words in self.text():
                return time.monotonic() - self.began
            assert self.process.poll() is None, f"it ended early:\n{self.text()}"
            time.sleep(0.1)
        raise AssertionError(f"{words!r} did not come within {seconds} s:\n{self.text()}")

    def press_ctrl_c(self) -> int:
        os.killpg(self.process.pid, signal.SIGINT)  # a terminal sends it to the whole group
        return self.process.wait(60)

    def end(self) -> None:
        """Clean up after a test. The script stops its servers when it gets SIGTERM."""
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(45)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait()
                raise AssertionError(f"it did not stop when asked:\n{self.text()}") from None
