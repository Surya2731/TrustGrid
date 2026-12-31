"""UI-12: settings an administrator changes in the app, and a rule switched off."""

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from helpers import GOOD_PASSWORD, add_user, make_app
from incident_helpers import API, event, failed_logins, machine_login, sign_in, store
from response_helpers import playbook, state, targets, write
from trustgrid.api.locks import bulk_write_lock
from trustgrid.db.models import AuditRecord, OrganizationRecord, PlatformSettingRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.session import session_scope
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role
from trustgrid.settings.catalog import CATALOG, MAX_NAMES
from trustgrid.settings.service import SettingsKeeper, keeper_of

URL = f"{API}/settings"
Headers = dict[str, str]
KEYS = [
    "stale_days", "unused_permission_days", "timebound_max_days", "shared_hosts_threshold",
    "shared_hosts_window_hours", "key_max_age_days", "key_max_age_standard_days",
    "dormant_integration_days", "alert_merge_minutes", "incident_window_minutes", "max_affected",
    "max_actions_per_hour", "second_person", "admin_roles", "generic_names", "protected_accounts",
    "break_glass_accounts",
]  # fmt: skip


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


def shown(client: TestClient, headers: Headers) -> dict[str, dict[str, Any]]:
    answer = client.get(URL, headers=headers)
    assert answer.status_code == 200, answer.text
    return {item["key"]: item for item in answer.json()["items"]}


def version_of(client: TestClient, headers: Headers) -> str:
    answer = client.get(URL, headers=headers)
    assert answer.status_code == 200, answer.text
    version: str = answer.json()["version"]
    return version


def put(client: TestClient, headers: Headers, status: int = 200, **values: Any) -> Any:
    """What the page does: look, change, save."""
    body = {"version": version_of(client, headers), "values": values}
    answer = client.put(URL, headers=headers, json=body)
    assert answer.status_code == status, answer.text
    return answer.json()


def stored(app: FastAPI) -> dict[str, Any]:
    with session_scope(app.state.session_factory) as session:
        return {r.key: r.value for r in session.scalars(select(PlatformSettingRecord))}


def entries(app: FastAPI, action: str) -> list[AuditRecord]:
    with session_scope(app.state.session_factory) as session:
        return list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == action).order_by(AuditRecord.seq)
            )
        )


# Reading and changing -------------------------------------------------------------------------
def test_ui_12_only_the_listed_settings_can_be_changed(client: TestClient, admin: Headers) -> None:
    found = shown(client, admin)
    assert sorted(found) == sorted(KEYS)
    for item in found.values():
        assert item["value"] == item["default"]
        assert (item["changed"], item["updated_by"], item["updated_at"]) == (False, None, None)
        assert item["label"]
        assert item["description"]
        if item["type"] == "number":
            assert item["unit"]
            assert item["minimum"] <= item["value"] <= item["maximum"]
        else:
            assert (item["minimum"], item["maximum"], item["unit"]) == (None, None, None)


def test_ui_12_a_change_says_who_and_when_and_null_goes_back(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    put(client, admin, stale_days=30, generic_names=[" Lobby ", "lobby", "Frontdesk"])
    found = shown(client, admin)
    assert (found["stale_days"]["value"], found["stale_days"]["default"]) == (30, 60)
    assert found["stale_days"]["changed"] is True
    assert found["stale_days"]["updated_by"] == "admin@example.com"
    assert found["stale_days"]["updated_at"]
    assert found["generic_names"]["value"] == ["lobby", "frontdesk"]
    assert found["unused_permission_days"]["changed"] is False
    back = {i["key"]: i for i in put(client, admin, stale_days=None)["items"]}
    assert (back["stale_days"]["value"], back["stale_days"]["changed"]) == (60, False)
    assert stored(app) == {"generic_names": ["lobby", "frontdesk"]}


def test_ui_12_a_change_is_audited_with_the_values_before_and_after(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    put(client, {**admin, "X-Organization": DEFAULT}, stale_days=30, admin_roles=["ops"])
    put(client, admin, stale_days=30)  # the same again changes nothing, so there is no entry
    put(client, admin, stale_days=None)
    first, second = entries(app, "settings.updated")
    assert first.before == {"stale_days": 60, "admin_roles": []}
    assert first.after == {"stale_days": 30, "admin_roles": ["ops"]}
    assert (first.actor_email, first.organization_id) == ("admin@example.com", None)
    assert (second.before, second.after) == ({"stale_days": 30}, {"stale_days": 60})


# Two administrators at the same time ------------------------------------------------------------
def test_ui_12_a_page_that_is_out_of_date_saves_nothing(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    """Both opened the page, both add an account. The first entry must not be lost unnoticed."""
    other = sign_in(client, app, Role.ADMIN, email="second@example.com")
    first, second = version_of(client, admin), version_of(client, other)
    assert first == second
    body = {"version": first, "values": {"protected_accounts": ["ceo"]}}
    saved = client.put(URL, headers=admin, json=body)
    assert saved.status_code == 200, saved.text
    body = {"version": second, "values": {"protected_accounts": ["cfo"], "stale_days": 30}}
    late = client.put(URL, headers=other, json=body)
    assert (late.status_code, late.json()["code"]) == (409, "settings_changed")
    assert "Nothing was saved" in late.json()["message"]
    assert stored(app) == {"protected_accounts": ["ceo"]}
    assert app.state.settings.protected_accounts == ["ceo"]
    assert app.state.settings.stale_days == 60
    assert len(entries(app, "settings.updated")) == 1

    assert (
        version_of(client, other) == saved.json()["version"] != first
    )  # the answer is enough to go on
    body = {"version": saved.json()["version"], "values": {"protected_accounts": ["ceo", "cfo"]}}
    assert client.put(URL, headers=other, json=body).status_code == 200
    assert app.state.settings.protected_accounts == ["ceo", "cfo"]


def test_ui_12_each_stored_change_gives_a_version_that_was_not_there_before(
    client: TestClient, admin: Headers
) -> None:
    versions = [version_of(client, admin)]
    for change in (30, 31, 30, None, 30, None):  # the same values again are a change too
        versions.append(put(client, admin, stale_days=change)["version"])
    assert len(set(versions)) == len(versions)
    assert put(client, admin, stale_days=None)["version"] == versions[-1]  # nothing was stored
    put(client, admin, 422, stale_days=0)
    assert version_of(client, admin) == versions[-1]
    chosen = {**admin, "X-Organization": DEFAULT}  # the same, whichever one the console shows
    assert version_of(client, chosen) == versions[-1]


@pytest.mark.parametrize("version", [None, 1, "", "x" * 65, ["0"]])
def test_ui_12_without_the_version_last_seen_nothing_is_saved(
    client: TestClient, app: FastAPI, admin: Headers, version: Any
) -> None:
    for body in ({"values": {"stale_days": 30}}, {"version": version, "values": {"stale_days": 3}}):
        answer = client.put(URL, headers=admin, json=body)
        assert (answer.status_code, answer.json()["code"]) == (422, "validation_error")
        assert "version" in str(answer.json()["details"])
    assert stored(app) == {}


def test_ui_12_a_made_up_version_is_a_409(client: TestClient, app: FastAPI, admin: Headers) -> None:
    put(client, admin, stale_days=30)
    for version in ("0", "1", "nonsense"):
        body = {"version": version, "values": {"stale_days": 31}}
        assert client.put(URL, headers=admin, json=body).status_code == 409
    assert stored(app) == {"stale_days": 30}


def test_ui_12_the_version_is_the_same_after_a_restart(tmp_path: Path) -> None:
    world = World(tmp_path)
    with world.running() as (_, client, headers):
        put(client, headers, stale_days=30)
        before = version_of(client, headers)
    with world.running() as (_, client, headers):
        assert version_of(client, headers) == before


def test_ui_12_of_many_with_the_same_version_one_is_saved(tmp_path: Path) -> None:
    with World(tmp_path).running() as (app, client, headers):
        version = version_of(client, headers)
        ready = threading.Barrier(8)
        answers: dict[int, int] = {}

        def change(number: int) -> None:
            body = {"version": version, "values": {"protected_accounts": [f"n{number}"]}}
            ready.wait()
            answers[number] = client.put(URL, headers=headers, json=body).status_code

        threads = [threading.Thread(target=change, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sorted(answers.values()) == [200] + [409] * 7
        [saved] = [f"n{n}" for n, status in answers.items() if status == 200]
        assert stored(app) == {"protected_accounts": [saved]}
        assert app.state.settings.protected_accounts == [saved]


# What is refused --------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [-1, 0, -(10**30)])
def test_ui_12_t02_negative_days_are_a_validation_error_and_nothing_is_saved(
    client: TestClient, app: FastAPI, admin: Headers, value: int
) -> None:
    body = put(client, admin, 422, unused_permission_days=30, stale_days=value)
    assert body["code"] == "validation_error"
    assert [d["field"] for d in body["details"]] == ["stale_days"]
    assert body["details"][0]["message"] == "must be between 1 and 3650 days"
    assert "stale_days" in body["message"]
    assert stored(app) == {}
    assert app.state.settings.stale_days == 60
    assert app.state.settings.unused_permission_days == 90
    assert entries(app, "settings.updated") == []


@pytest.mark.parametrize("key", [k for k in KEYS if CATALOG[k].is_number])
def test_ui_12_each_number_has_a_smallest_and_a_largest(
    client: TestClient, app: FastAPI, admin: Headers, key: str
) -> None:
    item = shown(client, admin)[key]
    put(client, admin, 422, **{key: item["minimum"] - 1})
    put(client, admin, 422, **{key: item["maximum"] + 1})
    assert stored(app) == {}
    put(client, admin, **{key: item["minimum"]})
    put(client, admin, **{key: item["maximum"]})
    assert getattr(app.state.settings, key) == item["maximum"]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("stale_days", ["30"]),
        ("generic_names", 3),
        ("generic_names", ["x" * 256]),
        ("generic_names", ["a\u0000b"]),
        ("generic_names", ["line\nbreak"]),
        ("generic_names", [f"n{i}" for i in range(MAX_NAMES + 1)]),
        ("action_mode", ["auto"]),
        ("detect_auto", 0),
        ("jwt_secret", ["x" * 40]),
        ("model_config", 1),
        ("__class__", 1),
        ("enable_live_actions", 1),
        ("'; DROP TABLE platform_settings; --", 1),
    ],
)
def test_ui_12_what_is_not_allowed_is_refused_by_name(
    client: TestClient, app: FastAPI, admin: Headers, key: str, value: Any
) -> None:
    body = put(client, admin, 422, max_affected=7, **{key: value})
    assert [d["field"] for d in body["details"]] == [key]
    assert stored(app) == {}
    assert app.state.settings.max_affected == 50
    assert app.state.settings.action_mode == "dry_run"


@pytest.mark.parametrize(
    "values",
    [
        b'{"stale_days": true}', b"{}", b"[]", b"null", b'{"stale_days": 1.5}',
        b'{"stale_days": "x"}', b'{"generic_names": ["\\ud800"]}', b'{"generic_names": [null]}',
        b'{"stale_days": 1e999}', None,
    ],
)  # fmt: skip
def test_ui_12_a_body_of_another_shape_is_a_422(
    client: TestClient, app: FastAPI, admin: Headers, values: bytes | None
) -> None:
    bodies = [b"", b"[]", b"{}", b'{"version": "0"}']
    if values is not None:
        bodies = [b'{"version": "0", "values": ' + values + b"}"]
    headers = {**admin, "Content-Type": "application/json"}
    for body in bodies:
        answer = client.put(URL, headers=headers, content=body)
        assert (answer.status_code, answer.json()["code"]) == (422, "validation_error")
    assert stored(app) == {}


def test_ui_12_a_yes_or_no_is_true_or_false_and_nothing_else(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    item = shown(client, admin)["second_person"]
    assert (item["type"], item["group"], item["value"], item["default"]) == (
        "yes_no", "response", False, False,
    )  # fmt: skip
    assert (item["unit"], item["minimum"], item["maximum"]) == (None, None, None)
    for wrong in (0, 1, ["true"], []):
        body = put(client, admin, 422, second_person=wrong)
        assert body["details"][0]["message"] == "must be true or false"
    for wrong in ("true", 1.0, {}):
        assert put(client, admin, 422, second_person=wrong)["code"] == "validation_error"
    assert put(client, admin, 422, max_affected=True)["details"][0]["message"] == (
        "must be a whole number"
    )
    assert stored(app) == {}
    [saved] = [i for i in put(client, admin, second_person=True)["items"] if i["changed"]]
    assert (saved["key"], saved["value"], saved["default"]) == ("second_person", True, False)
    assert saved["value"] is app.state.settings.second_person is True
    assert stored(app)["second_person"] is True
    [entry] = entries(app, "settings.updated")
    assert (entry.before, entry.after) == ({"second_person": False}, {"second_person": True})
    assert entry.after is not None
    assert entry.after["second_person"] is True
    put(client, admin, second_person=None)
    assert stored(app) == {}
    assert app.state.settings.second_person is False


def test_ui_12_a_yes_of_the_environment_is_the_default() -> None:
    app = make_app(second_person=True)
    with TestClient(app) as client:
        admin = sign_in(client, app, Role.ADMIN)
        item = shown(client, admin)["second_person"]
        assert (item["value"], item["default"], item["changed"]) == (True, True, False)
        put(client, admin, second_person=False)
        assert app.state.settings.second_person is False
        assert shown(client, admin)["second_person"]["changed"] is True
        put(client, admin, second_person=None)
        assert app.state.settings.second_person is True


@pytest.mark.parametrize("value", ["true", [], 7])
def test_ui_12_a_stored_yes_or_no_of_another_shape_is_ignored(value: Any) -> None:
    app = make_app()
    _keep(app, "second_person", value)
    with TestClient(app) as client:
        admin = sign_in(client, app, Role.ADMIN)
        assert app.state.settings.second_person is False
        put(client, admin, second_person=True)  # and can be put right
        assert app.state.settings.second_person is True
        assert stored(app)["second_person"] is True


def test_ui_12_every_wrong_key_is_named_at_once(client: TestClient, admin: Headers) -> None:
    body = put(client, admin, 422, stale_days=0, max_affected=0, nonsense=1)
    assert sorted(d["field"] for d in body["details"]) == ["max_affected", "nonsense", "stale_days"]


@pytest.mark.parametrize("key", ["protected_accounts", "break_glass_accounts"])
def test_ui_12_a_protected_name_of_the_environment_stays(key: str) -> None:
    app = make_app(**{key: "ceo@corp.example"})
    with TestClient(app, raise_server_exceptions=False) as client:
        headers = sign_in(client, app, Role.ADMIN)
        body = put(client, headers, 422, **{key: ["cfo@corp.example"]})
        assert "ceo@corp.example is set in the environment" in body["message"]
        put(client, headers, 422, **{key: []})
        put(client, headers, **{key: ["cfo@corp.example", "CEO@corp.example"]})
        assert stored(app) == {key: ["cfo@corp.example"]}  # only what was added
        assert set(getattr(app.state.settings, key)) == {"ceo@corp.example", "cfo@corp.example"}
        put(client, headers, **{key: ["ceo@corp.example"]})  # what was added here can go
        assert stored(app) == {}
        assert shown(client, headers)[key]["changed"] is False


@pytest.mark.parametrize("role", list(Role))
def test_ui_12_only_who_may_manage_settings_reads_or_writes_them(
    client: TestClient, app: FastAPI, role: Role
) -> None:
    from trustgrid.auth.permissions import ROLE_PERMISSIONS, Permission

    own = DEFAULT if role in (Role.ENTERPRISE, Role.CUSTOMER) else None
    headers = sign_in(client, app, role, organization=own)
    may = Permission.SETTINGS_MANAGE in ROLE_PERMISSIONS[role]
    assert may is (role is Role.ADMIN)
    assert client.get(URL, headers=headers).status_code == (200 if may else 403)
    body = {"version": "0", "values": {"stale_days": 30}}
    answer = client.put(URL, headers=headers, json=body)
    assert answer.status_code == (200 if may else 403)
    assert app.state.settings.stale_days == (30 if may else 60)


def test_ui_12_nobody_without_signing_in(client: TestClient) -> None:
    assert client.get(URL).status_code == 401
    body = {"version": "0", "values": {"stale_days": 30}}
    assert client.put(URL, json=body).status_code == 401


# In force at once, and after a restart ----------------------------------------------------------
class World:
    """TRUSTGRID on a database file, that can be stopped and started again."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self._made = False

    @contextmanager
    def running(self, **settings: Any) -> Iterator[tuple[FastAPI, TestClient, Headers]]:
        app = make_app(
            db_url=f"sqlite:///{self._folder}/t.db", data_dir=self._folder,
            playbooks_dir=self._folder / "playbooks",
            **{"action_mode": "auto", **settings},
        )  # fmt: skip
        if not self._made:
            add_user(app, email="boss@example.com", role=Role.ADMIN)
        self._made = True
        with TestClient(app, raise_server_exceptions=False) as client:
            answer = client.post(
                f"{API}/auth/login", json={"email": "boss@example.com", "password": GOOD_PASSWORD}
            )
            yield app, client, {"Authorization": f"Bearer {answer.json()['access_token']}"}


def ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def upload(client: TestClient, headers: Headers, kind: str, body: str) -> None:
    answer = client.post(
        f"{API}/imports",
        params={"import_type": kind},
        content=body,
        headers={**headers, "Content-Type": "text/csv", "X-Organization": DEFAULT},
    )
    assert answer.status_code < 300, answer.text
    assert answer.json()["failed"] == 0, answer.text


def estate(app: FastAPI, client: TestClient, headers: Headers) -> None:
    upload(
        client, headers, "identities",
        "source,external_id,name,enabled,last_login\n"
        f"entra,ann,Ann Lee,true,{ago(40)}\nentra,bob,Bob Jones,true,{ago(1)}\n"
        f"entra,zoe,Zoe Fox,true,{ago(1)}\nentra,lobby,Lobby,true,{ago(1)}\n"
        f"entra,cat,Cat Diaz,true,{ago(1)}\nentra,dan,Dan Kim,true,{ago(1)}\n",
    )  # fmt: skip
    upload(
        client, headers, "permissions",
        "source,external_id,permission,scope,granted_at,last_used\n"
        f"entra,bob,files:Read,,,{ago(40)}\n",
    )  # fmt: skip
    upload(
        client, headers, "roles",
        "source,external_id,role,scope,granted_at,expires_at,last_used\n"
        f"entra,ann,Global Administrator,,,{ago(-5)},\nentra,cat,Night Shift Lead,,,,\n"
        "entra,zoe,Global Administrator,,,,\n",
    )  # fmt: skip
    upload(
        client, headers, "credentials",
        "source,external_id,credential_id,type,issued_at,last_used,active\n"
        f"entra,zoe,k1,access_key,{ago(40)},,true\n"
        f"entra,bob,k2,access_key,{ago(100)},,true\n",
    )  # fmt: skip
    upload(
        client, headers, "integrations",
        "source,external_id,vendor,name,owner,last_used,scopes\n"
        f"entra,x,V,App,ana@x.test,{ago(40)},openid\n",
    )  # fmt: skip
    start = datetime.now(UTC) - timedelta(days=3)
    for who, hosts, apart in (("dan", 4, 1), ("cat", 6, 10)):
        store(
            app,
            [event(start + timedelta(hours=apart * n), who, "login", device_id=f"{who}-{n}")
             for n in range(hosts)],
        )  # fmt: skip


def names(client: TestClient, headers: Headers, path: str) -> list[str]:
    answer = client.get(f"{API}/{path}", headers=headers)
    assert answer.status_code == 200, answer.text
    return sorted(i.get("external_id") or i["rule"] for i in answer.json()["items"])


def unused(client: TestClient, headers: Headers) -> int:
    everybody = client.get(f"{API}/identities", headers=headers).json()["items"]
    bob = next(i["id"] for i in everybody if i["external_id"] == "bob")
    found: int = client.get(f"{API}/identities/{bob}/permissions", headers=headers).json()["unused"]
    return found


def detected(
    app: FastAPI, client: TestClient, headers: Headers, events: list[Any], *accounts: str
) -> tuple[Headers, str]:
    """The scheduler's own look at an organization of its own, so that nothing found earlier
    counts."""
    with session_scope(app.state.session_factory) as session:
        made = OrganizationRepository(session).add(Organization(name=f"O{datetime.now(UTC)}")).id
    targets(app, *(("account", name) for name in accounts), organization=made)
    store(app, events, made)
    app.state.collectors.detect_new()
    return {**headers, "X-Organization": made}, made


def count_of(what: str) -> Callable[..., Any]:
    """Two bursts of failed sign-ins 40 minutes apart, and two different alerts 3 hours apart."""

    def look(app: FastAPI, client: TestClient, headers: Headers) -> Any:
        at = datetime.now(UTC) - timedelta(hours=8)
        events = (
            [*failed_logins(at), *failed_logins(at + timedelta(minutes=40))]
            if what == "alerts"
            else [*machine_login(at), *machine_login(at + timedelta(hours=3))]
        )
        mine, _ = detected(app, client, headers, events)
        return client.get(f"{API}/{what}", headers=mine).json()["total"]

    return look


def account_left_alone(app: FastAPI, client: TestClient, headers: Headers) -> Any:
    """An automatic playbook that would act on two accounts, and whether it was held back."""
    at = datetime.now(UTC) - timedelta(hours=1)
    events = [*machine_login(at), *machine_login(at, "svc-two")]
    for each in events:  # one address makes them one incident
        events[events.index(each)] = each.model_copy(update={"src_ip": "203.0.113.9"})
    mine, made = detected(app, client, headers, events, "svc-sync", "svc-two")
    [found] = client.get(f"{API}/runs", headers=mine).json()["items"]
    if found["status"] != "blocked":
        for _ in range(100):  # the app's own workers do it
            if not state(app, "account", "svc-sync", made)["enabled"]:
                break
            threading.Event().wait(0.1)
        assert state(app, "account", "svc-sync", made)["enabled"] is False
    else:
        assert state(app, "account", "svc-sync", made)["enabled"] is True
    return found["status"] == "blocked"


def listed(path: str) -> Callable[..., Any]:
    return lambda _app, client, headers: names(client, headers, path)


# key -> a new value, what to look at, and what that shows before and after.
IN_FORCE: dict[str, tuple[Any, Callable[..., Any], Any, Any]] = {
    "stale_days": (30, listed("identities?stale=true"), [], ["ann"]),
    "unused_permission_days": (30, lambda _a, c, h: unused(c, h), 0, 1),
    "timebound_max_days": (
        1, listed("identities/standing-admins"), ["zoe"], ["ann", "zoe"]),
    "admin_roles": (
        ["Night Shift Lead"], listed("identities/standing-admins"),
        ["zoe"], ["cat", "zoe"]),
    "shared_hosts_threshold": (3, listed("identities/shared-accounts"), [], ["cat", "dan"]),
    "shared_hosts_window_hours": (72, listed("identities/shared-accounts"), [], ["cat"]),
    "generic_names": (["lobby"], listed("identities/shared-accounts"), [], ["lobby"]),
    "key_max_age_days": (30, listed("identities/overdue-credentials"), [], ["zoe"]),
    "key_max_age_standard_days": (60, listed("identities/overdue-credentials"), [], ["bob"]),
    "dormant_integration_days": (
        30, listed("integrations/findings"), [], ["integration.dormant"]),
    "alert_merge_minutes": (120, count_of("alerts"), 2, 1),
    "incident_window_minutes": (300, count_of("incidents"), 2, 1),
    "max_affected": (1, account_left_alone, False, True),
    "max_actions_per_hour": (1, account_left_alone, False, True),
    # What it does to an approval is tested with the playbook runs (RSP-02).
    "second_person": (True, lambda a, _c, _h: a.state.settings.second_person, False, True),
    "protected_accounts": (["CORP\\svc-sync"], account_left_alone, False, True),
    "break_glass_accounts": (["svc-sync"], account_left_alone, False, True),
}  # fmt: skip
DISABLE = "\n  - {action: disable_account, target: '${incident.actors}'}"


def test_ui_12_every_setting_is_shown_to_be_in_force() -> None:
    assert sorted(IN_FORCE) == sorted(KEYS)


INVENTORY = [k for k in KEYS if CATALOG[k].group in ("identity", "keys", "integrations")]


def test_ui_12_a_limit_for_the_inventory_is_in_force_at_once_and_after_a_restart(
    tmp_path: Path,
) -> None:
    def looks() -> dict[str, Any]:
        return {key: IN_FORCE[key][1](app, client, headers) for key in INVENTORY}

    world = World(tmp_path)
    with world.running() as (app, client, headers):
        estate(app, client, headers)
        unchanged = looks()
        for key in INVENTORY:
            new, look, before, after = IN_FORCE[key]
            assert look(app, client, headers) == before, key
            put(client, headers, **{key: new})
            assert look(app, client, headers) == after, key
            put(client, headers, **{key: None})
            assert look(app, client, headers) == before, key
        put(client, headers, **{key: IN_FORCE[key][0] for key in INVENTORY})
        together = looks()
        assert all(together[key] != unchanged[key] for key in INVENTORY)
    with world.running() as (app, client, headers):  # nobody asks for the settings first
        assert looks() == together
        assert {k for k, item in shown(client, headers).items() if item["changed"]} == {*INVENTORY}
        put(client, headers, **dict.fromkeys(INVENTORY))
    with world.running() as (app, client, headers):
        assert looks() == unchanged


@pytest.mark.parametrize("key", [k for k in KEYS if k not in INVENTORY])
def test_ui_12_a_limit_for_detection_or_playbooks_is_in_force_at_once_and_after_a_restart(
    tmp_path: Path, key: str
) -> None:
    new, look, before, after = IN_FORCE[key]
    write(tmp_path / "playbooks", playbook(DISABLE, mode="auto"))
    world = World(tmp_path)
    with world.running() as (app, client, headers):
        assert look(app, client, headers) == before
        put(client, headers, **{key: new})
        assert look(app, client, headers) == after
    with world.running() as (app, client, headers):  # nobody asks for the settings first
        assert look(app, client, headers) == after
        assert shown(client, headers)[key]["changed"] is True
        put(client, headers, **{key: None})
        assert look(app, client, headers) == before


def test_ui_12_the_environment_can_still_protect_more_after_a_change(tmp_path: Path) -> None:
    world = World(tmp_path)
    with world.running(protected_accounts="ceo") as (_, client, headers):
        put(client, headers, protected_accounts=["ceo", "cfo"])
    with world.running(protected_accounts="cto") as (app, client, headers):
        assert app.state.settings.protected_accounts == ["cto", "cfo"]  # and the ceo is gone
        assert shown(client, headers)["protected_accounts"]["default"] == ["cto"]


def test_ui_12_a_stored_value_that_no_longer_fits_is_left_out_and_the_app_starts(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    with world.running() as (app, _, _), session_scope(app.state.session_factory) as session:
        for key, value in (("stale_days", 10**9), ("action_mode", "auto"), ("max_affected", 7),
                           ("generic_names", "x"), ("key_max_age_days", None)):  # fmt: skip
            session.add(
                PlatformSettingRecord(
                    key=key, value=value, updated_by="old", updated_at=datetime.now(UTC)
                )
            )
    with world.running(action_mode="dry_run") as (app, client, headers):
        settings = app.state.settings
        assert (settings.stale_days, settings.max_affected, settings.action_mode) == (
            60, 7, "dry_run",
        )  # fmt: skip
        assert (settings.generic_names, settings.key_max_age_days) == ([], 90)
        assert shown(client, headers)["max_affected"]["value"] == 7


def test_ui_12_the_environment_may_be_above_the_maximum_of_the_app() -> None:
    app = make_app(max_affected=5000)
    with TestClient(app) as client:
        headers = sign_in(client, app, Role.ADMIN)
        assert shown(client, headers)["max_affected"]["maximum"] == 5000
        put(client, headers, max_affected=5000)
        put(client, headers, 422, max_affected=5001)


def test_ui_12_what_could_not_be_stored_is_not_in_force(
    client: TestClient, app: FastAPI, admin: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: Any, **__: Any) -> None:
        raise RuntimeError("no audit, no change")

    monkeypatch.setattr("trustgrid.settings.service.record", broken)
    body = {"version": version_of(client, admin), "values": {"stale_days": 30}}
    assert client.put(URL, headers=admin, json=body).status_code == 500
    assert version_of(client, admin) == body["version"]
    assert app.state.settings.stale_days == 60
    assert stored(app) == {}


def test_ui_12_two_at_once_leave_what_is_stored_in_force(tmp_path: Path) -> None:
    with World(tmp_path).running() as (app, client, headers):
        answers: list[int] = []

        def change(days: int) -> None:
            """Until it is saved: whoever was late looks again."""
            values = {"stale_days": days, "unused_permission_days": days}
            for _ in range(8):  # each time somebody is late, somebody else was saved
                body = {"version": version_of(client, headers), "values": values}
                status = client.put(URL, headers=headers, json=body).status_code
                if status != 409:
                    break
            answers.append(status)

        threads = [threading.Thread(target=change, args=(10 + n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert answers == [200] * 8
        settings = app.state.settings
        assert stored(app) == {
            "stale_days": settings.stale_days,
            "unused_permission_days": settings.unused_permission_days,
        }
        assert settings.stale_days == settings.unused_permission_days
        chain = [(e.before, e.after) for e in entries(app, "settings.updated")]
        for (_, one), (two, _) in zip(chain, chain[1:], strict=False):
            assert one == two  # each saw what the one before it had made


@pytest.mark.parametrize("to", ["break_glass_accounts", "protected_accounts"])
def test_ui_12_a_name_that_moves_between_the_lists_is_protected_all_the_time(
    to: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = make_app()
    client = TestClient(app)
    admin = sign_in(client, app, Role.ADMIN)
    settings = app.state.settings
    lists = {"protected_accounts", "break_glass_accounts"}
    source = (lists - {to}).pop()
    put(client, admin, **{source: ["ceo", "stays"]})
    seen: list[list[str]] = []
    write_it = type(settings).__setattr__

    def spy(self: Any, key: str, value: Any) -> None:
        write_it(self, key, value)
        if self is settings and key in lists:  # what an action would go by just now
            seen.append([*settings.protected_accounts, *settings.break_glass_accounts])

    monkeypatch.setattr(type(settings), "__setattr__", spy)
    put(client, admin, **{source: ["stays"], to: ["ceo", "new"]})
    assert seen
    assert all({"ceo", "stays"} <= set(names) for names in seen), seen
    assert getattr(settings, source) == ["stays"]
    assert getattr(settings, to) == ["ceo", "new"]
    seen.clear()
    put(client, admin, **{source: ["ceo"], to: None})
    assert all("ceo" in names for names in seen), seen
    assert (getattr(settings, source), getattr(settings, to)) == (["ceo"], [])


def test_ui_12_a_change_waits_for_an_import_and_readers_do_not_wait_for_it(tmp_path: Path) -> None:
    """An import keeps the database for longer than a statement waits for it (5 seconds)."""
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        admin = sign_in(client, app, Role.ADMIN)
        answers: list[Any] = []
        body = {"version": version_of(client, admin), "values": {"stale_days": 30}}
        thread = threading.Thread(
            target=lambda: answers.append(client.put(URL, headers=admin, json=body))
        )
        with bulk_write_lock, app.state.session_factory() as importing:
            importing.execute(update(OrganizationRecord).values(name="Being imported"))
            thread.start()
            thread.join(timeout=6)
            assert answers == []  # neither done nor refused
            read: list[Any] = []
            reader = threading.Thread(target=lambda: read.append(shown(client, admin)))
            reader.start()
            reader.join(timeout=10)
            assert read, "reading waits for the change that waits for the import"
            assert read[0]["stale_days"]["changed"] is False
            importing.commit()
        thread.join(timeout=30)
        assert answers[0].status_code == 200, answers[0].text
        assert shown(client, admin)["stale_days"]["value"] == 30


def test_ui_12_the_database_may_be_away_at_the_start(tmp_path: Path) -> None:
    """The stored values are put in force as soon as it is back, without a request. Until then
    `loaded` is false, so that nothing acts without knowing whom to leave alone."""
    world = World(tmp_path)
    with world.running() as (app, client, headers):
        put(client, headers, protected_accounts=["ceo"])
        assert keeper_of(app).loaded is True
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)
    keeper = SettingsKeeper(app.state.settings)
    away = True

    def sessions() -> Any:
        if away:
            raise RuntimeError("away")
        return app.state.session_factory()

    assert keeper.loaded is False
    try:
        keeper.start(sessions)
        assert (keeper.loaded, keeper.load(sessions)) == (False, False)
        assert app.state.settings.protected_accounts == []
        away = False
        for _ in range(50):
            if keeper.loaded:
                break
            threading.Event().wait(0.1)
        assert keeper.loaded is True
        assert app.state.settings.protected_accounts == ["ceo"]
    finally:
        keeper.stop()
        app.state.engine.dispose()


def _keep(app: FastAPI, key: str, value: Any) -> None:
    with session_scope(app.state.session_factory) as session:
        session.merge(
            PlatformSettingRecord(
                key=key, value=value, updated_by="old", updated_at=datetime.now(UTC)
            )
        )


def test_ui_12_a_list_of_protected_accounts_that_cannot_be_read_is_not_loaded() -> None:
    """Another setting falls back to its default. For these that would leave somebody unprotected,
    so nothing may act until an administrator has saved the list again."""
    app = make_app()
    _keep(app, "stale_days", 10**9)
    _keep(app, "protected_accounts", "ceo")
    keeper = SettingsKeeper(app.state.settings)
    app.state.settings_keeper = keeper
    with TestClient(app, raise_server_exceptions=False) as client:
        assert keeper.loaded is False
        headers = sign_in(client, app, Role.ADMIN)
        assert shown(client, headers)["protected_accounts"]["value"] == []
        put(client, headers, max_affected=9)
        assert keeper.loaded is False
        put(client, headers, protected_accounts=["ceo"])
        assert keeper.loaded is True
        assert app.state.settings.protected_accounts == ["ceo"]


def test_ui_12_a_stored_list_counts_also_when_the_environment_makes_it_too_long() -> None:
    app = make_app(protected_accounts=",".join(f"e{n}" for n in range(300)))
    _keep(app, "protected_accounts", [f"s{n}" for n in range(300)])
    with TestClient(app):
        assert keeper_of(app).loaded is True
        assert len(app.state.settings.protected_accounts) == 600


# T01: a rule --------------------------------------------------------------------------------------
def test_ui_12_t01_switching_a_rule_off_is_persisted_and_audited(tmp_path: Path) -> None:
    """Through the API, the scheduler's detection, a restart and the audit log."""
    world = World(tmp_path)

    def noticed(app: FastAPI, client: TestClient, headers: Headers) -> int:
        at = datetime.now(UTC) - timedelta(hours=1)
        mine, _ = detected(app, client, headers, machine_login(at))
        total: int = client.get(f"{API}/alerts", headers=mine).json()["total"]
        return total

    def on(client: TestClient, headers: Headers) -> bool:
        rules = client.get(f"{API}/rules", headers=headers).json()["items"]
        return bool(next(r["enabled"] for r in rules if r["id"] == "DR-011"))

    with world.running() as (app, client, headers):
        assert (on(client, headers), noticed(app, client, headers)) == (True, 1)
        answer = client.patch(f"{API}/rules/DR-011", headers=headers, json={"enabled": False})
        assert answer.status_code == 200, answer.text
        assert (on(client, headers), noticed(app, client, headers)) == (False, 0)
    with world.running() as (app, client, headers):
        assert (on(client, headers), noticed(app, client, headers)) == (False, 0)
        log = client.get(f"{API}/audit", params={"action": "rule.updated"}, headers=headers).json()
        [entry] = log["items"]
        assert (entry["target_id"], entry["actor"]["email"]) == ("DR-011", "boss@example.com")
        assert (entry["before"]["enabled"], entry["after"]["enabled"]) == (True, False)
