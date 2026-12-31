"""Okta through its Management API v1, with an API token.

Read in the reference at developer.okta.com: "Retrieve a user", "Suspend a user", "Unsuspend a
user", "Expire the password", "Reset the factors", "Revoke all user sessions", and the page on rate
limits.
"""

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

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

_ID = re.compile(r"[A-Za-z0-9]{20}")
_NEEDS = "an administrator role that may manage this user"
_USED_TO_BE_ACTIVE = ("ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY")


class Okta(System):
    kind = "okta"
    title = "Okta"
    spec = Spec(
        settings={
            "domain": SettingSpec(
                r"[a-z0-9][a-z0-9-]{0,62}\.(okta|oktapreview|okta-emea)\.com",
                "your Okta domain, such as example.okta.com",
            )
        },
        credential={"token": SettingSpec(r"[!-~]{20,512}", "an API token")},
    )
    actions = {
        a.action: a
        for a in (
            LiveAction(
                "disable_account", "account",
                "suspends the user. Groups and apps are kept",
                {"enabled": False}, "The user could not sign in already",
                leaves={"status": "SUSPENDED"},
            ),
            LiveAction(
                "enable_account", "account", "lifts the suspension of the user",
                {"enabled": True}, "The user was not suspended", leaves={"status": "ACTIVE"},
            ),
            LiveAction(
                "revoke_sessions", "account",
                "ends the user's sessions, and the tokens of apps they signed in to",
                {"sessions": "ended"},
                cannot_undo="An ended session cannot be opened again: the person signs in again",
            ),
            LiveAction(
                "reset_password", "account",
                "expires the password: the user chooses a new one at the next sign-in",
                {"must_change_password": True},  # nosec B105
                "The password was expired already",
                cannot_undo="An expired password cannot be made valid again",
            ),
            LiveAction(
                "reset_mfa", "account", "removes every MFA method of the user",
                {"mfa_enrolled": False},
                cannot_undo="The person has to enrol a method again",
            ),
        )
    }  # fmt: skip

    def __init__(self, settings: dict[str, str], credential: dict[str, str], line: Line) -> None:
        super().__init__(settings, credential, line)
        self._own: str | None = None
        self._base = f"https://{settings['domain']}/api/v1/users"

    @classmethod
    def hosts(cls, settings: dict[str, str]) -> frozenset[str]:
        return frozenset({settings["domain"]})

    @classmethod
    def where(cls, settings: dict[str, str]) -> str:
        return settings["domain"]

    def check(self) -> None:
        self._owner()

    # Requests -----------------------------------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return headers(Authorization=f"SSWS {self._credential['token']}")

    def _get(self, name: str) -> dict[str, Any] | None:
        request = HttpRequest(f"{self._base}/{quote(name, safe='')}", self._headers())
        answer = self.line.request(request, changes=False)
        if answer.status == 404:
            return None
        if answer.status != 200:
            raise refused(answer.status, self.title, _NEEDS)
        return document(answer, self.title)

    def _change(self, method: str, path: str) -> None:
        request = HttpRequest(f"{self._base}/{path}", self._headers(), method, b"")
        answer = self.line.request(request, changes=True)
        if not 200 <= answer.status < 300:
            raise refused(answer.status, self.title, _NEEDS)

    def _owner(self) -> str:
        """The user the API token belongs to."""
        if self._own is None:
            found = (self._get("me") or {}).get("id")
            if not isinstance(found, str):
                raise LiveError(f"{self.title} did not say whose API token this is")
            self._own = found
        return self._own

    # Finding ------------------------------------------------------------------------------------
    def find(self, action: LiveAction, names: Sequence[str], ids: Sequence[str] = ()) -> list[Real]:
        exact = [n for n in names if n.strip().lower() != "me" and "/" not in n and len(n) <= 100]
        found = [self._user(action, name) for name in exact]
        for name in ids:
            if name not in exact and _ID.fullmatch(name):
                real = self._user(action, name)
                found.append(real if real is not None and real.id == name else None)
        return unique(found)

    def read(self, action: LiveAction, thing_id: str, login: str) -> Real | None:
        return self._user(action, thing_id) if _ID.fullmatch(thing_id) else None

    def _user(self, action: LiveAction, name: str) -> Real | None:
        found = self._get(name)
        if found is None:
            return None
        profile = found.get("profile")
        profile = profile if isinstance(profile, dict) else {}
        user_id, login, status = found.get("id"), profile.get("login"), found.get("status")
        if not isinstance(user_id, str) or not _ID.fullmatch(user_id):
            raise LiveError(f"{self.title} answered with something that could not be read")
        # It also takes the part before the @ for a login: only the whole one counts here.
        if not isinstance(login, str) or (name != user_id and name.lower() != login.lower()):
            return None
        refuse = self._why_not(action.action, status)
        if user_id == self._owner():
            refuse = "The API token of this connection belongs to this user"
        first, last = profile.get("firstName"), profile.get("lastName")
        full = " ".join(texts(first, last))
        changed = found.get("statusChanged")
        return Real(
            system=self.kind,
            kind="account",
            id=user_id,
            login=login,
            shown=full or login,
            state=self._state(action.action, user_id, status),
            names=texts(
                user_id, login, profile.get("email"), profile.get("secondEmail"),
                profile.get("displayName"), full, profile.get("employeeNumber"),
            ),
            refuse=refuse,
            stamp=changed if isinstance(changed, str) else None,
            also=texts(*profile.values()),  # an organization can have fields of its own there
        )  # fmt: skip

    @staticmethod
    def _why_not(action: str, status: Any) -> str | None:
        if action == "disable_account" and status in ("PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY"):
            return f"Okta suspends active users only, and this one is {status}: do it by hand"
        if action == "enable_account" and status not in (*_USED_TO_BE_ACTIVE, "SUSPENDED"):
            return f"This user is {status}, not suspended: activate them by hand"
        if action == "reset_password" and status not in ("ACTIVE", "PASSWORD_EXPIRED"):
            return f"The password of a user who is {status} cannot be expired"
        return None

    def _state(self, action: str, user_id: str, status: Any) -> dict[str, Any]:
        if action in ("disable_account", "enable_account"):
            return {"enabled": status in _USED_TO_BE_ACTIVE, "status": status}
        if action == "reset_password":
            return {"must_change_password": status == "PASSWORD_EXPIRED"}
        if action == "reset_mfa":
            return {"mfa_enrolled": "not known"}
        return {"sessions": "not known"}

    # Changing -----------------------------------------------------------------------------------
    def do(self, action: LiveAction, real: Real, *, undo: bool = False) -> None:
        user = quote(real.id, safe="")
        if action.action in ("disable_account", "enable_account"):
            suspend = (action.action == "disable_account") != undo
            self._change("POST", f"{user}/lifecycle/{'suspend' if suspend else 'unsuspend'}")
        elif undo:
            raise LiveError(action.cannot_undo or "This cannot be undone")
        elif action.action == "revoke_sessions":
            self._change("DELETE", f"{user}/sessions?oauthTokens=true")
        elif action.action == "reset_password":
            self._change("POST", f"{user}/lifecycle/expire_password")
        elif action.action == "reset_mfa":
            self._change("POST", f"{user}/lifecycle/reset_factors")
        else:
            raise LiveError(f"{self.title} has nothing like {action.action}")
