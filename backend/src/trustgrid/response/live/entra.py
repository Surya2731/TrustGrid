"""Microsoft Entra ID through Microsoft Graph v1.0.

Read in the documentation at learn.microsoft.com/graph: "Get user", "Update user",
"revokeSignInSessions", "Get servicePrincipal", "Update servicePrincipal"; and "OAuth 2.0 client
credentials flow" for the token.
"""

import json
import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlencode

from trustgrid.collect.http import HttpRequest
from trustgrid.response.live.errors import LiveError
from trustgrid.response.live.http import Line
from trustgrid.response.live.systems import (
    LiveAction,
    Real,
    SettingSpec,
    Spec,
    System,
    document,
    headers,
    refused,
    texts,
    unique,
)

_LOGIN = "login.microsoftonline.com"
_GRAPH = "graph.microsoft.com"
_API = f"https://{_GRAPH}/v1.0"
_GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
_IS_GUID = re.compile(_GUID)
_IS_UPN = re.compile(r"[A-Za-z0-9'._!#^~-]{1,64}@[A-Za-z0-9.-]{1,48}")  # what a login may hold
# The tenants of Microsoft itself. Its own apps are what Microsoft 365 is made of.
_MICROSOFT = frozenset(
    {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
)
_USER = (
    "id", "userPrincipalName", "displayName", "accountEnabled", "mail", "otherMails",
    "proxyAddresses", "mailNickname", "employeeId", "onPremisesSyncEnabled",
    "onPremisesSamAccountName", "onPremisesUserPrincipalName", "signInSessionsValidFromDateTime",
)  # fmt: skip
_APP = (
    "id", "appId", "displayName", "appDisplayName", "accountEnabled", "appOwnerOrganizationId",
    "servicePrincipalNames",
)  # fmt: skip
_SYNCED = (
    "This account is kept in step with an on-premises directory, which would undo the change: do "
    "it there"
)


class Entra(System):
    kind = "entra"
    title = "Entra ID"
    spec = Spec(
        settings={
            "tenant": SettingSpec(
                rf"{_GUID}|[a-z0-9-]+(\.[a-z0-9-]+)+",
                "the tenant's id, or its domain such as example.onmicrosoft.com",
            ),
            "client_id": SettingSpec(_GUID, "the application (client) id, a GUID"),
        },
        credential={"client_secret": SettingSpec(r"[!-~]{8,512}", "the value of a client secret")},
    )
    actions = {
        a.action: a
        for a in (
            LiveAction(
                "disable_account", "account",
                "blocks sign-in for the user (accountEnabled false)",
                {"enabled": False}, "Sign-in was blocked already",
            ),
            LiveAction(
                "enable_account", "account",
                "allows the user to sign in (accountEnabled true)",
                {"enabled": True}, "The user could sign in already",
            ),
            LiveAction(
                "revoke_sessions", "account",
                "ends the user's sessions (revokeSignInSessions). Access that was already given "
                "can last some minutes longer",
                {"sessions": "ended"},
                cannot_undo="An ended session cannot be opened again: the person signs in again",
            ),
            LiveAction(
                "reset_password", "account",
                "makes the user choose a new password at the next sign-in",
                {"must_change_password": True},  # nosec B105
                cannot_undo="Asking for a new password cannot be taken back here",
            ),
            LiveAction(
                "revoke_oauth_grants", "grant",
                "disables the app in the whole tenant (its service principal), for everybody who "
                "uses it. Tokens it already has can work for about another hour",
                {"active": False}, "The app was disabled already",
            ),
        )
    }  # fmt: skip

    def __init__(self, settings: dict[str, str], credential: dict[str, str], line: Line) -> None:
        super().__init__(settings, credential, line)
        self._token: str | None = None

    @classmethod
    def hosts(cls, settings: dict[str, str]) -> frozenset[str]:
        return frozenset({_LOGIN, _GRAPH})

    @classmethod
    def where(cls, settings: dict[str, str]) -> str:
        return settings["tenant"].lower()

    def check(self) -> None:
        self._get("/users?$top=1&$select=id", "User.Read.All")

    # Requests -----------------------------------------------------------------------------------
    def _bearer(self) -> str:
        """Asking for a token changes nothing, although it is a POST."""
        if self._token is None:
            form = {
                "client_id": self._settings["client_id"],
                "scope": f"https://{_GRAPH}/.default",
                "client_secret": self._credential["client_secret"],
                "grant_type": "client_credentials",
            }
            tenant = quote(self._settings["tenant"], safe="")
            answer = self.line.request(
                HttpRequest(
                    f"https://{_LOGIN}/{tenant}/oauth2/v2.0/token",
                    headers(Content_Type="application/x-www-form-urlencoded"),
                    "POST",
                    urlencode(form).encode(),
                ),
                changes=False,
            )
            if answer.status != 200:
                raise LiveError(f"{self.title} refused the credential of this connection")
            token = document(answer, self.title).get("access_token")
            if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
                raise LiveError(f"{self.title} gave no access token")
            self._token = token
        return self._token

    def _get(self, path: str, needs: str) -> dict[str, Any] | None:
        request = HttpRequest(f"{_API}{path}", headers(Authorization=f"Bearer {self._bearer()}"))
        answer = self.line.request(request, changes=False)
        if answer.status == 404:
            return None
        if answer.status != 200:
            raise refused(answer.status, self.title, needs)
        return document(answer, self.title)

    def _change(self, method: str, path: str, body: dict[str, Any] | None, needs: str) -> None:
        request = HttpRequest(
            f"{_API}{path}",
            headers(Authorization=f"Bearer {self._bearer()}", Content_Type="application/json"),
            method,
            b"" if body is None else json.dumps(body).encode(),
        )
        answer = self.line.request(request, changes=True)
        if not 200 <= answer.status < 300:
            raise refused(answer.status, self.title, needs)

    # Finding ------------------------------------------------------------------------------------
    def find(self, action: LiveAction, names: Sequence[str], ids: Sequence[str] = ()) -> list[Real]:
        if action.kind == "grant":
            return unique(
                [
                    self._app(action, f"/servicePrincipals{which}", name)
                    for name in names
                    if _IS_GUID.fullmatch(name)
                    for which in (f"(appId='{name}')", f"/{name}")
                ]
            )
        exact = [n for n in names if _IS_GUID.fullmatch(n) or _IS_UPN.fullmatch(n)]
        exact += [n for n in ids if _IS_GUID.fullmatch(n)]
        return unique([self._user(action, name) for name in dict.fromkeys(exact)])

    def read(self, action: LiveAction, thing_id: str, login: str) -> Real | None:
        if not _IS_GUID.fullmatch(thing_id):
            return None
        if action.kind == "grant":
            return self._app(action, f"/servicePrincipals/{thing_id}", thing_id)
        return self._user(action, thing_id)

    def _user(self, action: LiveAction, name: str) -> Real | None:
        path = f"/users/{quote(name, safe='')}?$select={','.join(_USER)}"
        found = self._get(path, "User.Read.All")
        if found is None:
            return None
        user_id, login = found.get("id"), found.get("userPrincipalName")
        if not isinstance(user_id, str) or not _IS_GUID.fullmatch(user_id):
            raise LiveError(f"{self.title} answered with something that could not be read")
        if not isinstance(login, str) or name.lower() not in (user_id.lower(), login.lower()):
            return None  # it answered with another one than was asked for
        stamp = None
        if action.action in ("disable_account", "enable_account"):
            enabled = found.get("accountEnabled")
            if not isinstance(enabled, bool):
                raise LiveError(f"{self.title} did not say whether the account is enabled")
            state: dict[str, Any] = {"enabled": enabled}
        elif action.action == "revoke_sessions":
            state = {"sessions": "not known"}
            stamp = found.get("signInSessionsValidFromDateTime")
        else:
            state = {"must_change_password": "not known"}  # nosec B105
        synced = found.get("onPremisesSyncEnabled") is True and action.action != "revoke_sessions"
        proxies = [p.rpartition(":")[2] for p in texts(found.get("proxyAddresses"))]
        return Real(
            system=self.kind,
            kind="account",
            id=user_id.lower(),
            login=login,
            shown=str(found.get("displayName") or login),
            state=state,
            names=texts(*(found.get(n) for n in _USER if n != "proxyAddresses"), proxies),
            refuse=_SYNCED if synced else None,
            stamp=stamp if isinstance(stamp, str) else None,
        )

    def _app(self, action: LiveAction, path: str, name: str) -> Real | None:
        found = self._get(f"{path}?$select={','.join(_APP)}", "Application.Read.All")
        if found is None:
            return None
        thing_id, app_id = found.get("id"), found.get("appId")
        if (
            not isinstance(thing_id, str)
            or not _IS_GUID.fullmatch(thing_id)
            or not isinstance(app_id, str)
            or name.lower() not in (thing_id.lower(), app_id.lower())
        ):
            return None
        enabled = found.get("accountEnabled")
        if not isinstance(enabled, bool):
            raise LiveError(f"{self.title} did not say whether the app is enabled")
        refuse = None
        if app_id.lower() == self._settings["client_id"].lower():
            refuse = "This is the app TRUSTGRID itself uses to reach Entra ID"
        elif str(found.get("appOwnerOrganizationId")).lower() in _MICROSOFT:
            refuse = "This app is a part of Microsoft 365 itself: other services stop without it"
        return Real(
            system=self.kind,
            kind="grant",
            id=thing_id.lower(),
            login=app_id.lower(),
            shown=str(found.get("displayName") or app_id),
            state={"active": enabled},
            names=texts(*(found.get(n) for n in _APP if n != "appOwnerOrganizationId")),
            refuse=refuse,
        )

    # Changing -----------------------------------------------------------------------------------
    def do(self, action: LiveAction, real: Real, *, undo: bool = False) -> None:
        user = f"/users/{real.id}"
        if action.action in ("disable_account", "enable_account"):
            value = (action.action == "enable_account") != undo
            self._change(
                "PATCH", user, {"accountEnabled": value},
                "User.EnableDisableAccount.All, and a role that may do it to this user",
            )  # fmt: skip
        elif action.action == "revoke_oauth_grants":
            self._change(
                "PATCH", f"/servicePrincipals/{real.id}", {"accountEnabled": undo},
                "Application.ReadWrite.All",
            )  # fmt: skip
        elif undo:
            raise LiveError(action.cannot_undo or "This cannot be undone")
        elif action.action == "revoke_sessions":
            self._change("POST", f"{user}/revokeSignInSessions", None, "User.RevokeSessions.All")
        elif action.action == "reset_password":
            self._change(
                "PATCH", user, {"passwordProfile": {"forceChangePasswordNextSignIn": True}},
                "User-PasswordProfile.ReadWrite.All, and a role that may do it to this user",
            )  # fmt: skip
        else:
            raise LiveError(f"{self.title} has nothing like {action.action}")
