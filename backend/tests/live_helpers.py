"""Stand-ins for Microsoft Graph, Okta and AWS IAM (RSP-10). Nothing here reaches a network.

`World.send` takes the place of the one function that opens a connection. It behaves as the
providers' documentation says, for the requests TRUSTGRID makes, and fails the test for any other.
Every credential, id and name is made up.
"""

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit
from xml.sax.saxutils import escape

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, NOW, machine_login, sign_in
from response_helpers import act, ask, playbook, world_with
from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.response.live.errors import UnknownError
from trustgrid.response.live.sigv4 import signed
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.user import Role

T = NOW - timedelta(hours=2)
TENANT = "11111111-2222-4333-8444-555555555555"
CLIENT = "66666666-7777-4888-8999-000000000000"
ACCOUNT = "123456789012"
CREDENTIALS = {
    "entra": {"client_secret": "made-up-client-secret-value"},
    "okta": {"token": "00made-up-okta-api-token-value"},
    "aws": {
        "access_key_id": "AKIAEXAMPLE000000001",
        "secret_access_key": "madeUpSecretAccessKeyEXAMPLE000000000000",
    },
}
SETTINGS = {
    "entra": {"tenant": TENANT, "client_id": CLIENT},
    "okta": {"domain": "corp-test.okta.com"},
    "aws": {"account": ACCOUNT},
}
SECRETS = tuple(v for some in CREDENTIALS.values() for v in some.values())
TOKEN = "made-up-access-token"  # noqa: S105
DENY = "arn:aws:iam::aws:policy/AWSDenyAll"
ADA = "aaaaaaaa-0000-4000-8000-000000000001"
APP = "bbbbbbbb-0000-4000-8000-000000000002"
APP_ID = "cccccccc-0000-4000-8000-000000000003"
ADA_OKTA = "00uADA00000000000001"
OWNER_OKTA = "00uTRUSTGRID00000001"
LOGIN = "ada@corp.example"
ARN = f"arn:aws:iam::{ACCOUNT}:user/svc-sync"
OWN_ARN = f"arn:aws:iam::{ACCOUNT}:user/trustgrid"
KEY = "AKIAEXAMPLE000000002"
ON: dict[str, Any] = {
    "enable_live_actions": True, "allow_external_calls": True, "action_mode": "approval",
}  # fmt: skip

Answer = HttpResponse | Exception | Callable[[], HttpResponse | None] | None


@dataclass(frozen=True)
class Call:
    system: str
    what: str  # "PATCH /users/…", "AttachUserPolicy"
    changes: bool


def reply(status: int, body: Any = None, **headers: str) -> HttpResponse:
    data = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
    return HttpResponse(status, {k.replace("_", "-"): v for k, v in headers.items()}, data)


def no_answer() -> UnknownError:
    return UnknownError("did not answer")


@dataclass
class World:
    entra: dict[str, dict[str, Any]] = field(default_factory=dict)
    apps: dict[str, dict[str, Any]] = field(default_factory=dict)
    okta: dict[str, dict[str, Any]] = field(default_factory=dict)
    aws: dict[str, dict[str, Any]] = field(default_factory=dict)  # by user name
    calls: list[Call] = field(default_factory=list)
    account: str = ACCOUNT
    only_reads: bool = False
    # (part of the call, what happens instead, how often). None as the answer: as usual, after the
    # callable did its thing.
    odd: list[list[Any]] = field(default_factory=list)
    limits: list[float] = field(default_factory=list)

    @property
    def changes(self) -> list[str]:
        return [c.what for c in self.calls if c.changes]

    def instead(self, part: str, answer: Answer, times: int = 1) -> None:
        self.odd.append([part, answer, times])

    def send(self, request: HttpRequest, seconds: float) -> HttpResponse:
        assert seconds <= 10
        self.limits.append(seconds)
        parts = urlsplit(request.url)
        assert parts.scheme == "https"
        host = parts.hostname or ""
        if host == "login.microsoftonline.com":
            return self._token(request, parts.path)
        if host == "graph.microsoft.com":
            assert request.headers["Authorization"] == f"Bearer {TOKEN}"
            path = unquote(parts.path).removeprefix("/v1.0")
            return self._do("entra", f"{request.method} {path}", request, request.method != "GET",
                            lambda: self._graph(request, path))  # fmt: skip
        if host == SETTINGS["okta"]["domain"]:
            assert request.headers["Authorization"] == f"SSWS {CREDENTIALS['okta']['token']}"
            path = unquote(parts.path).removeprefix("/api/v1/users")
            return self._do("okta", f"{request.method} {path}", request, request.method != "GET",
                            lambda: self._okta(request, path))  # fmt: skip
        if host in ("iam.amazonaws.com", "sts.amazonaws.com"):
            form = dict(parse_qsl((request.body or b"").decode(), strict_parsing=True))
            self._signed_well(request, host)
            action = form["Action"]
            return self._do("aws", action, request, not action.startswith(("Get", "List")),
                            lambda: self._iam(action, form, host))  # fmt: skip
        pytest.fail(f"a request to {host}")

    def _do(
        self, system: str, what: str, request: HttpRequest, changes: bool,
        usual: Callable[[], HttpResponse],
    ) -> HttpResponse:  # fmt: skip
        if changes and self.only_reads:
            pytest.fail(f"a request that changes something, where only reading is allowed: {what}")
        self.calls.append(Call(system, what, changes))
        for one in self.odd:
            part, answer, times = one
            if part in what and times > 0:
                one[2] -= 1
                if callable(answer) and not isinstance(answer, HttpResponse):
                    answer = answer()
                if isinstance(answer, Exception):
                    raise answer
                if answer is not None:
                    return answer
                break
        return usual()

    # Entra ID -----------------------------------------------------------------------------------
    def _token(self, request: HttpRequest, path: str) -> HttpResponse:
        assert (request.method, path) == ("POST", f"/{TENANT}/oauth2/v2.0/token")
        form = dict(parse_qsl((request.body or b"").decode()))
        assert form["scope"] == "https://graph.microsoft.com/.default"
        if form["client_secret"] != CREDENTIALS["entra"]["client_secret"]:
            return reply(401, {"error": "invalid_client"})
        return reply(200, {"token_type": "Bearer", "expires_in": 3599, "access_token": TOKEN})

    def user(self, upn: str = LOGIN, id: str = ADA, **more: Any) -> dict[str, Any]:
        self.entra[id] = {
            "id": id, "userPrincipalName": upn, "displayName": "Ada King", "accountEnabled": True,
            "mail": upn, "otherMails": [], "proxyAddresses": [f"SMTP:{upn}"], "employeeId": None,
            "onPremisesSyncEnabled": None,
            "signInSessionsValidFromDateTime": "2026-01-01T00:00:00Z", **more,
        }  # fmt: skip
        return self.entra[id]

    def app(self, id: str = APP, app_id: str = APP_ID, **more: Any) -> dict[str, Any]:
        self.apps[id] = {
            "id": id, "appId": app_id, "displayName": "Mail Helper", "accountEnabled": True,
            "appOwnerOrganizationId": "99999999-0000-4000-8000-000000000009", **more,
        }  # fmt: skip
        return self.apps[id]

    def _graph(self, request: HttpRequest, path: str) -> HttpResponse:
        select = "$select=" in unquote(urlsplit(request.url).query)
        if request.method == "GET" and path == "/users":
            return reply(200, {"value": []})
        kind, _, rest = path.lstrip("/").partition("/")
        if found := re.fullmatch(r"/servicePrincipals\(appId='(.+)'\)", path):
            thing = next((a for a in self.apps.values() if a["appId"] == found[1]), None)
        elif kind == "servicePrincipals":
            thing = self.apps.get(rest.lower())
        else:
            assert kind == "users"
            name = rest.removesuffix("/revokeSignInSessions").lower()
            thing = self.entra.get(name) or next(
                (u for u in self.entra.values() if u["userPrincipalName"].lower() == name), None
            )
        if thing is None:
            return reply(404, {"error": {"code": "Request_ResourceNotFound"}})
        if request.method == "GET":
            assert select, "these fields are only given when they are asked for"
            return reply(200, thing)
        if request.method == "POST":
            assert path.endswith("/revokeSignInSessions")
            thing["signInSessionsValidFromDateTime"] = "2026-12-01T12:00:00Z"
            return reply(200, {"value": True})
        assert request.method == "PATCH"
        body = json.loads(request.body or b"")
        assert len(body) == 1
        assert set(body) <= {"accountEnabled", "passwordProfile"}
        thing.update(body)
        return reply(204)

    # Okta ---------------------------------------------------------------------------------------
    def okta_user(
        self, login: str = LOGIN, id: str = ADA_OKTA, status: str = "ACTIVE", **profile: Any
    ) -> dict[str, Any]:
        self.okta[id] = {
            "id": id, "status": status, "statusChanged": "2026-01-01T00:00:00.000Z",
            "profile": {
                "login": login, "email": login, "firstName": "Ada", "lastName": "King", **profile,
            },
        }  # fmt: skip
        return self.okta[id]

    def moved(self, id: str, status: str) -> None:
        """Okta puts a user in another state, and says when."""
        user = self.okta[id]
        before = datetime.fromisoformat(user["statusChanged"])
        user.update(status=status, statusChanged=(before + timedelta(days=1)).isoformat())

    def _okta(self, request: HttpRequest, path: str) -> HttpResponse:
        name, _, what = path.lstrip("/").partition("/")
        if name == "me":
            return reply(200, {"id": OWNER_OKTA, "status": "ACTIVE", "profile": {"login": "tg"}})
        user = self.okta.get(name) or next(  # the part before the @ is enough for Okta
            (
                u for u in self.okta.values()
                if name.lower() in (login := u["profile"]["login"].lower(), login.split("@")[0])
            ),
            None,
        )  # fmt: skip
        if user is None:
            return reply(404, {"errorCode": "E0000007"})
        if request.method == "GET":
            assert not what
            return reply(200, user)
        needs, to = {
            "lifecycle/suspend": ("ACTIVE", "SUSPENDED"),
            "lifecycle/unsuspend": ("SUSPENDED", "ACTIVE"),
            "lifecycle/expire_password": ("ACTIVE", "PASSWORD_EXPIRED"),
            "lifecycle/reset_factors": (user["status"], user["status"]),
            "sessions": (user["status"], user["status"]),
        }[what]
        assert request.method == ("DELETE" if what == "sessions" else "POST")
        if user["status"] != needs:
            return reply(400, {"errorCode": "E0000001"})
        if to != needs:
            self.moved(user["id"], to)
        return reply(204 if what == "sessions" else 200)

    # AWS ----------------------------------------------------------------------------------------
    def iam_user(self, name: str = "svc-sync", path: str = "/", **more: Any) -> dict[str, Any]:
        self.aws[name] = {
            "id": f"AIDA{name.upper().replace('-', '')}0001", "path": path, "policies": [],
            "keys": {KEY: "Active"} if name == "svc-sync" else {}, "password": None, **more,
        }  # fmt: skip
        return self.aws[name]

    @staticmethod
    def _signed_well(request: HttpRequest, host: str) -> None:
        given = request.headers
        plain = {k: v for k, v in given.items() if k not in ("Authorization", "Host", "X-Amz-Date")}
        now = datetime.strptime(given["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        assert given == signed(
            host, plain, request.body or b"", region="us-east-1", service=host.split(".")[0],
            now=now, key_id=CREDENTIALS["aws"]["access_key_id"],
            secret=CREDENTIALS["aws"]["secret_access_key"],
        )  # fmt: skip

    def _iam(self, action: str, form: dict[str, str], host: str) -> HttpResponse:
        def xml(inside: str = "") -> HttpResponse:
            text = f"<{action}Result>{inside}</{action}Result>"
            space = f'xmlns="https://{host}/doc/{form["Version"]}/"'
            return reply(200, f"<{action}Response {space}>{text}</{action}Response>".encode())

        if action == "GetCallerIdentity":
            assert form["Version"] == "2011-06-15"
            return xml(
                f"<Arn>arn:aws:iam::{self.account}:user/trustgrid</Arn><UserId>AIDATG</UserId>"
                f"<Account>{self.account}</Account>"
            )
        assert form["Version"] == "2010-05-08"
        if action == "GetAccessKeyLastUsed":
            for name, user in self.aws.items():
                if form["AccessKeyId"] in user["keys"]:
                    return xml(f"<UserName>{name}</UserName>")
            return aws_error(403, "AccessDenied")
        name = form["UserName"]
        user = self.aws.get(name)
        if user is None:
            return aws_error(404, "NoSuchEntity")
        if action == "GetUser":
            arn = f"arn:aws:iam::{self.account}:user{user['path']}{name}"
            return xml(
                f"<User><UserId>{user['id']}</UserId><UserName>{escape(name)}</UserName>"
                f"<Arn>{arn}</Arn><Path>{user['path']}</Path></User>"
            )
        if action == "ListAttachedUserPolicies":
            held = "".join(f"<member><PolicyArn>{p}</PolicyArn></member>" for p in user["policies"])
            return xml(
                f"<AttachedPolicies>{held}</AttachedPolicies><IsTruncated>false</IsTruncated>"
            )
        if action == "ListAccessKeys":
            held = "".join(
                f"<member><AccessKeyId>{k}</AccessKeyId><Status>{s}</Status></member>"
                for k, s in user["keys"].items()
            )
            return xml(f"<AccessKeyMetadata>{held}</AccessKeyMetadata>")
        if action == "GetLoginProfile":
            if user["password"] is None:
                return aws_error(404, "NoSuchEntity")
            asked = str(user["password"]).lower()
            return xml(
                f"<LoginProfile><PasswordResetRequired>{asked}</PasswordResetRequired>"
                "</LoginProfile>"
            )
        if action == "AttachUserPolicy":
            user["policies"].append(form["PolicyArn"])
        elif action == "DetachUserPolicy":
            user["policies"].remove(form["PolicyArn"])
        elif action == "UpdateAccessKey":
            user["keys"][form["AccessKeyId"]] = form["Status"]
        elif action == "UpdateLoginProfile":
            assert form["PasswordResetRequired"] == "true"
            assert "Password" not in form
            user["password"] = True
        else:
            pytest.fail(f"an action nobody expects: {action}")
        return xml()


def aws_error(status: int, code: str) -> HttpResponse:
    return reply(
        status, f"<ErrorResponse><Error><Code>{code}</Code></Error></ErrorResponse>".encode()
    )


# An app with these systems ----------------------------------------------------------------------
DISABLE = """
  - action: disable_account
    target: ${incident.actor}
"""


def live_app(
    folder: Path, world: World, steps: str = DISABLE, *, more: str = "", **settings: Any
) -> FastAPI:
    app = world_with(folder, playbook(steps, more=more), **{**ON, **settings})
    runtime_of(app).live.send = world.send
    return app


def body_of(kind: str, **changes: Any) -> dict[str, Any]:
    return {
        "kind": kind, "name": f"Test {kind}", "settings": SETTINGS[kind],
        "credential": CREDENTIALS[kind], **changes,
    }  # fmt: skip


def connect(
    client: TestClient, headers: dict[str, str], *kinds: str, on: bool = True
) -> dict[str, str]:
    """Add, check and switch on. Returns the ids by kind."""
    ids = {}
    for kind in kinds:
        made = client.post(f"{API}/live-connections", json=body_of(kind), headers=headers)
        assert made.status_code == 201, made.text
        ids[kind] = made.json()["id"]
        if on:
            one = f"{API}/live-connections/{ids[kind]}"
            checked = client.post(f"{one}/check", headers=headers)
            assert checked.json()["problem"] is None, checked.text
            assert client.patch(one, json={"enabled": True}, headers=headers).status_code == 200
    return ids


def ada_events(**more: Any) -> list[Any]:
    """A service login by somebody who is known in Entra ID and Okta as ada@corp.example."""
    return list(machine_login(T, LOGIN, src_ip="203.0.113.9", **more))


def aws_events() -> list[Any]:
    return list(
        machine_login(
            T, ARN, src_ip="203.0.113.9", name="svc-sync", attributes={"access_key_id": KEY}
        )
    )


def starter(tmp_path: Path, world: World) -> Iterator[Any]:
    """For a fixture: starts an app with these systems connected and switched on."""
    opened: list[TestClient] = []

    def start(*kinds: str, steps: str | None = None, more: str = "", **settings: Any) -> Any:
        given = {} if steps is None else {"steps": steps}
        app = live_app(tmp_path / "p", world, more=more, **given, **settings)
        client = TestClient(app, raise_server_exceptions=False)
        client.__enter__()
        opened.append(client)
        admin = sign_in(client, app, Role.ADMIN)
        connect(client, admin, *kinds)
        world.calls.clear()
        return app, client, admin

    yield start
    for client in opened:
        client.__exit__(None, None, None)


def step(action: str, target: str = "actor") -> str:
    return f"\n  - {{action: {action}, target: '${{incident.{target}}}'}}"


def to_the_end(client: TestClient, admin: dict[str, str], case: str) -> dict[str, Any]:
    dry = ask(client, admin, case, live=True, dry_run=True)
    assert dry["status"] == "done", dry
    waiting = ask(client, admin, case, live=True)
    return act(client, admin, waiting["id"], "approve")
