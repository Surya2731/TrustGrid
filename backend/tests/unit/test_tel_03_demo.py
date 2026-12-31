"""TEL-03: the demo estate has a timeline worth looking at."""

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.datagen.demo import build_demo, load_demo
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)
API = "/api/v1"


def test_tel_03_the_demos_main_persona_has_a_timeline_across_sources() -> None:
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="small"))
        session.commit()
    add_user(app, email="analyst@example.com", role=Role.ANALYST)
    client = TestClient(app)
    token = client.post(
        f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    body = client.get(
        f"{API}/timeline",
        headers=headers,
        params={"entity": "viktor.hale@example.test", "to": NOW.isoformat(), "page_size": 200},
    ).json()

    assert body["entity_type"] == "identity"
    assert body["label"] == "Viktor Hale"
    assert {"idp", "cloud_audit"} <= set(body["by_source"])  # more than one kind of source
    times = [e["ts"] for e in body["items"]]
    assert times == sorted(times)
    assert len(times) == body["total"] >= 10
    assert all(e["synthetic"] for e in body["items"])  # all of it is demo data
    cloud = [e["action"] for e in body["items"] if e["source_type"] == "cloud_audit"]
    assert cloud == ["login", "list_buckets", "get_object"]  # the console, right after Lagos
