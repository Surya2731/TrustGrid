"""TRM-07: the same project sent in many times at once ends as one project with one list."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app

API = "/api/v1"


def test_trm_07_imports_of_one_project_at_the_same_time_do_not_mix(tmp_path: Path) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", advisories_dir=tmp_path)
    add_user(app)
    with TestClient(app) as client:
        login = {"email": "analyst@example.com", "password": GOOD_PASSWORD}
        token = client.post(f"{API}/auth/login", json=login).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "text/plain"}

        def send(number: int) -> int:
            body = "\n".join(f"p{number}-{n}==1.0" for n in range(300))
            return client.post(
                f"{API}/supply/projects",
                params={"name": "Shop", "filename": "requirements.txt"},
                content=body,
                headers=headers,
            ).status_code

        with ThreadPoolExecutor(6) as pool:
            assert list(pool.map(send, range(12))) == [201] * 12
        (project,) = client.get(f"{API}/supply/projects", headers=headers).json()["items"]
        assert project["packages"] == 300
        detail = client.get(f"{API}/supply/projects/{project['id']}", headers=headers).json()
        assert len({i["name"].split("-")[0] for i in detail["items"]}) == 1  # one sender's list
