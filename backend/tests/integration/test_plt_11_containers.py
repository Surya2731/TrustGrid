"""PLT-11: minimal, non-root container images and PostgreSQL Compose stack verification."""

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from cryptography.fernet import Fernet

REPO_ROOT = Path(__file__).resolve().parents[3]
DOCKERFILES = {
    "api": REPO_ROOT / "Dockerfile.api",
    "worker": REPO_ROOT / "Dockerfile.worker",
    "web": REPO_ROOT / "Dockerfile.web",
}
COMPOSE_FILE = REPO_ROOT / "compose.yaml"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
NGINX_CONF = REPO_ROOT / "deploy" / "nginx.conf"

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(
        r"(?:JWT_SECRET|MFA_ENCRYPTION_KEY|POSTGRES_PASSWORD)\s*[:=]\s*['\"]?[A-Za-z0-9+/=_-]{16,}"
    ),
    re.compile(r"COPY\s+[^\n]*\.env\b"),
    re.compile(r"PRIVATE KEY"),
)


def _final_stage_lines(dockerfile_text: str) -> list[str]:
    stages = re.split(r"(?m)^FROM\s+", dockerfile_text)
    assert len(stages) >= 3, "Expected a multi-stage Dockerfile (builder + minimal runtime)"
    return [
        line.strip()
        for line in ("FROM " + stages[-1]).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _docker_binary() -> str | None:
    docker = shutil.which("docker")
    if docker is None:
        return None
    proc = subprocess.run(  # noqa: S603
        [docker, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return docker if proc.returncode == 0 else None


def test_plt_11_t02_images_are_minimal_non_root_and_secret_free() -> None:
    """PLT-11-T02: Inspect Dockerfiles & build context -> non-root, no secrets, minimal base."""
    assert DOCKERIGNORE.is_file()
    ignore_lines = {line.strip() for line in DOCKERIGNORE.read_text().splitlines() if line.strip()}
    for required_ignore in (
        ".env",
        ".env.*",
        "data/",
        "backups/",
        "*.db",
        "*.tgbackup",
        "*.key",
        "*.pem",
    ):
        assert required_ignore in ignore_lines, f".dockerignore missing {required_ignore}"

    for name, path in DOCKERFILES.items():
        assert path.is_file(), f"Missing {path.name}"
        text = path.read_text()
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), (
                f"{path.name} matched forbidden secret pattern {pattern.pattern}"
            )

        final_lines = _final_stage_lines(text)
        base_line = final_lines[0]
        assert any(tag in base_line.lower() for tag in ("slim", "alpine", "distroless")), (
            f"{name} runtime base is not minimal: {base_line}"
        )

        user_lines = [line for line in final_lines if line.upper().startswith("USER ")]
        assert user_lines, f"{path.name} final stage must declare a non-root USER"
        final_user = user_lines[-1].split(None, 1)[1].strip()
        uid = final_user.split(":")[0]
        assert uid not in ("0", "root"), f"{path.name} runs as root: {final_user}"

        health_lines = [line for line in final_lines if line.upper().startswith("HEALTHCHECK ")]
        assert health_lines, f"{path.name} final stage must declare a HEALTHCHECK"


def test_plt_11_t01_compose_stack_wires_postgres_api_worker_and_web() -> None:
    """PLT-11-T01: Verify compose.yaml wires PostgreSQL, API, worker, and web securely."""
    assert COMPOSE_FILE.is_file()
    assert NGINX_CONF.is_file()

    compose_text = COMPOSE_FILE.read_text()
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(compose_text), (
            f"compose.yaml contains hardcoded secret: {pattern.pattern}"
        )

    data: dict[str, Any] = yaml.safe_load(compose_text)
    services: dict[str, Any] = data["services"]
    assert {"db", "migrate", "api", "worker", "web"} <= set(services)

    db = services["db"]
    assert "postgres:17" in db["image"]
    assert "pg_isready" in " ".join(db["healthcheck"]["test"])
    assert "no-new-privileges:true" in db["security_opt"]

    for svc_name in ("migrate", "api", "worker", "web"):
        svc = services[svc_name]
        assert svc.get("read_only") is True, f"{svc_name} should use read_only root filesystem"
        assert "no-new-privileges:true" in svc.get("security_opt", [])

    api = services["api"]
    worker = services["worker"]
    assert api["environment"]["TRUSTGRID_WORKER_MODE"] == "external"
    assert worker["environment"]["TRUSTGRID_WORKER_MODE"] == "external"
    assert "tgdata:/data" in api["volumes"]
    assert "tgdata:/data" in worker["volumes"]
    assert api["depends_on"]["db"]["condition"] == "service_healthy"
    assert api["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert worker["depends_on"]["db"]["condition"] == "service_healthy"
    assert worker["depends_on"]["migrate"]["condition"] == "service_completed_successfully"

    for key in ("TRUSTGRID_JWT_SECRET", "TRUSTGRID_MFA_ENCRYPTION_KEY"):
        assert ":?" in api["environment"][key], f"api {key} must require env value"
        assert ":?" in worker["environment"][key], f"worker {key} must require env value"
    assert ":?" in db["environment"]["POSTGRES_PASSWORD"]

    web = services["web"]
    assert web["depends_on"]["api"]["condition"] == "service_healthy"
    nginx = NGINX_CONF.read_text()
    assert "listen 8080;" in nginx
    assert "server_tokens off;" in nginx
    assert "proxy_pass http://api:8000;" in nginx
    assert "try_files $uri $uri/ /index.html;" in nginx


def test_plt_11_live_build_inspect_and_compose_signin() -> None:
    """Live Docker E2E for PLT-11-T01 & PLT-11-T02 (runs when Docker daemon is reachable)."""
    docker = _docker_binary()
    if docker is None:
        pytest.skip("Docker daemon is not reachable in this environment")

    project = f"tg-plt11-{secrets.token_hex(4)}"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        web_port = str(probe.getsockname()[1])
    env = {
        **os.environ,
        "POSTGRES_DB": "trustgrid",
        "POSTGRES_USER": "trustgrid",
        "POSTGRES_PASSWORD": secrets.token_hex(16),
        "TRUSTGRID_ENV": "dev",
        "TRUSTGRID_JWT_SECRET": secrets.token_hex(24),
        "TRUSTGRID_MFA_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "TRUSTGRID_ALLOWED_ORIGINS": f"http://127.0.0.1:{web_port}",
        "TRUSTGRID_WEB_PORT": web_port,
    }
    compose = [docker, "compose", "-f", str(COMPOSE_FILE), "-p", project]

    try:
        build = subprocess.run(  # noqa: S603
            [*compose, "build"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        assert build.returncode == 0, (
            f"docker compose build failed:\n{build.stdout}\n{build.stderr}"
        )

        # PLT-11-T02: Inspect every built image for non-root USER and absence of baked-in secrets.
        for svc, expected_uid in (("api", "10001"), ("worker", "10001"), ("web", "101")):
            image_name = f"{project}-{svc}"
            insp = subprocess.run(  # noqa: S603
                [docker, "image", "inspect", image_name],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            info = json.loads(insp.stdout)[0]
            user = str(info["Config"].get("User", ""))
            assert user.startswith(expected_uid), f"{image_name} user={user!r}, want {expected_uid}"
            env_list = info["Config"].get("Env") or []
            for entry in env_list:
                assert "JWT_SECRET" not in entry
                assert "MFA_ENCRYPTION_KEY" not in entry
                assert "POSTGRES_PASSWORD" not in entry

        # PLT-11-T01: Start the full stack (PostgreSQL + migrate + API + worker + web).
        up = subprocess.run(  # noqa: S603
            [*compose, "up", "-d", "--wait"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        assert up.returncode == 0, f"docker compose up failed:\n{up.stdout}\n{up.stderr}"

        base_url = f"http://127.0.0.1:{web_port}"
        with httpx.Client(base_url=base_url, timeout=10.0) as http:
            health_data = None
            for _ in range(30):
                try:
                    resp = http.get("/api/v1/health")
                    if resp.status_code == 200:
                        health_data = resp.json()
                        break
                except httpx.HTTPError:
                    time.sleep(1)
            assert health_data is not None, "Health endpoint never became ready via web container"
            assert health_data["status"] == "ok"
            assert health_data["database"] == "ok"

            spa = http.get("/")
            assert spa.status_code == 200
            assert '<div id="root">' in spa.text

            password = "container-smoke-passphrase-123"
            create_code = (
                "from trustgrid.core.config import get_settings\n"
                "from trustgrid.db.session import (\n"
                "    create_db_engine, make_session_factory, session_scope\n"
                ")\n"
                "from trustgrid.auth.service import AuthService\n"
                "from trustgrid.schemas.user import Role\n"
                "s = get_settings()\n"
                "e = create_db_engine(s.db_url)\n"
                "f = make_session_factory(e)\n"
                "with session_scope(f) as db:\n"
                "    AuthService(db, s).create_user(\n"
                f"        'admin@compose.test', '{password}', Role.ADMIN\n"
                "    )\n"
                "e.dispose()\n"
            )
            created = subprocess.run(  # noqa: S603
                [*compose, "exec", "-T", "api", "python", "-c", create_code],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert created.returncode == 0, f"create user failed: {created.stderr}"

            login = http.post(
                "/api/v1/auth/login",
                json={"email": "admin@compose.test", "password": password},
            )
            assert login.status_code == 200
            auth_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            me = http.get("/api/v1/users/me", headers=auth_headers)
            assert me.status_code == 200
            assert me.json()["email"] == "admin@compose.test"
            assert me.json()["role"] == "admin"

            queued = http.post("/api/v1/jobs/recompute-risk", headers=auth_headers)
            assert queued.status_code == 202
            job_id = queued.json()["id"]

            job_status = None
            for _ in range(30):
                job_resp = http.get(f"/api/v1/jobs/{job_id}", headers=auth_headers)
                assert job_resp.status_code == 200
                job_status = job_resp.json()["status"]
                if job_status == "done":
                    break
                time.sleep(0.5)
            assert job_status == "done", f"Worker container did not finish job ({job_status})"
    finally:
        subprocess.run(  # noqa: S603
            [*compose, "down", "-v", "--remove-orphans", "--rmi", "local"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
