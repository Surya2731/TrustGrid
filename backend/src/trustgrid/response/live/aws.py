"""AWS IAM users and their access keys, through the IAM and STS query APIs.

Read in the API reference at docs.aws.amazon.com/IAM: GetUser, ListAttachedUserPolicies,
AttachUserPolicy, DetachUserPolicy, GetLoginProfile, UpdateLoginProfile, GetAccessKeyLastUsed,
ListAccessKeys, UpdateAccessKey; and GetCallerIdentity in that of STS.

An IAM user has no switch that turns it off. Attaching AWS's own policy AWSDenyAll has that effect,
also on what the user is doing already, and taking it off again puts everything back.
"""

import re

# Document types are refused in _parse and response size is bounded in http.py.
import xml.etree.ElementTree as ET  # nosec B405
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlencode

from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.response.live.errors import LiveError, UnknownError
from trustgrid.response.live.http import USER_AGENT, Line
from trustgrid.response.live.sigv4 import signed
from trustgrid.response.live.systems import (
    LiveAction,
    Real,
    SettingSpec,
    Spec,
    System,
    refused,
    unique,
)

_IAM, _STS = "iam.amazonaws.com", "sts.amazonaws.com"
_VERSIONS = {_IAM: "2010-05-08", _STS: "2011-06-15"}
_REGION = "us-east-1"  # where IAM lives, for every region
DENY_ALL = "arn:aws:iam::aws:policy/AWSDenyAll"
_USER = re.compile(r"arn:aws:iam::(\d{12}):user/(?:[!-.0-~]+/)*([\w+=,.@-]{1,64})", re.ASCII)
_KEY = re.compile(r"AKIA[A-Z0-9]{12,28}")
_SLOW_DOWN = frozenset({"Throttling", "ThrottlingException", "RequestLimitExceeded"})
_UNCLEAR = frozenset({"RequestTimeout", "InternalFailure", "ServiceFailure"})
_PAGES = 20


def _parse(body: bytes) -> ET.Element | None:
    """An answer as a tree without namespaces. A document type is refused: that is how a small
    text is made into a huge one, and AWS sends none."""
    try:
        text = body.decode("utf-8")
        if "<!" in text:
            return None
        # Document types are refused above and response size is limited in http.py.
        root = ET.fromstring(text)  # noqa: S314  # nosec B314
    except (UnicodeDecodeError, ET.ParseError, ValueError):
        return None
    for element in root.iter():
        element.tag = element.tag.rpartition("}")[2]
    return root


def _code(answer: HttpResponse) -> str:
    root = None if answer.status < 400 else _parse(answer.body)
    return "" if root is None else (root.findtext(".//Error/Code") or "")


def _busy(answer: HttpResponse) -> bool:
    return answer.status == 429 or _code(answer) in _SLOW_DOWN


class Aws(System):
    kind = "aws"
    title = "AWS"
    unsure = " in this account, or it does not let TRUSTGRID look"
    spec = Spec(
        settings={"account": SettingSpec(r"[0-9]{12}", "the account's 12 digits")},
        credential={
            "access_key_id": SettingSpec(_KEY.pattern, "a key id that starts with AKIA"),
            "secret_access_key": SettingSpec(r"[A-Za-z0-9/+=]{16,128}", "the key's secret"),
        },
    )
    actions = {
        a.action: a
        for a in (
            LiveAction(
                "disable_account", "account",
                "attaches the policy AWSDenyAll to the IAM user, which stops everything it does",
                {"enabled": False}, "The policy AWSDenyAll was attached already",
            ),
            LiveAction(
                "enable_account", "account", "takes the policy AWSDenyAll off the IAM user",
                {"enabled": True}, "The policy AWSDenyAll was not attached",
            ),
            LiveAction(
                "reset_password", "account",
                "makes the IAM user choose a new console password at the next sign-in. Access keys "
                "go on working",
                {"must_change_password": True},  # nosec B105
                "A new password was asked for already",
                cannot_undo="Asking for a new password cannot be taken back here",
            ),
            LiveAction(
                "rotate_key", "key",
                "makes the access key inactive. No new key is made: its owner does that",
                {"active": False}, "The key was inactive already",
            ),
        )
    }  # fmt: skip

    def __init__(
        self,
        settings: dict[str, str],
        credential: dict[str, str],
        line: Line,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        super().__init__(settings, credential, line)
        self._clock = clock
        self._own: str | None = None

    @classmethod
    def hosts(cls, settings: dict[str, str]) -> frozenset[str]:
        return frozenset({_IAM, _STS})

    @classmethod
    def where(cls, settings: dict[str, str]) -> str:
        return settings["account"]

    def check(self) -> None:
        self._caller()

    # Requests -----------------------------------------------------------------------------------
    def _call(self, host: str, action: str, changes: bool, **values: str) -> HttpResponse:
        if not changes and not action.startswith(("Get", "List")):
            raise LiveError(f"{action} is not a request that only reads")
        body = urlencode(
            {"Action": action, **values, "Version": _VERSIONS[host]}, quote_via=quote
        ).encode()

        request = HttpRequest(
            f"https://{host}/",
            signed(
                host,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": USER_AGENT,
                },
                body,
                key_id=self._credential["access_key_id"],
                secret=self._credential["secret_access_key"],
                region=_REGION,
                service=host.partition(".")[0],
                now=self._clock(),
            ),
            "POST",
            body,
        )
        return self.line.request(request, changes=changes, busy=_busy)

    def _get(self, action: str, host: str = _IAM, **values: str) -> ET.Element | None:
        """None: there is no such thing."""
        answer = self._call(host, action, False, **values)
        if answer.status == 404 or _code(answer) == "NoSuchEntity":
            return None
        if answer.status != 200:
            raise self._refused(answer, action)
        root = _parse(answer.body)
        if root is None:
            raise LiveError(f"{self.title} answered with something that could not be read")
        return root

    def _refused(self, answer: HttpResponse, action: str) -> LiveError:
        bad = {"InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException"}
        status = 401 if _code(answer) in bad else answer.status
        return refused(status, self.title, f"iam:{action}")

    def _change(self, action: str, **values: str) -> None:
        answer = self._call(_IAM, action, True, **values)
        if 200 < answer.status < 300 or _code(answer) in _UNCLEAR:
            raise UnknownError(f"{self.title} gave no clear answer")
        if answer.status != 200:
            raise self._refused(answer, action)

    def _all(self, action: str, member: str, **values: str) -> list[ET.Element]:
        found: list[ET.Element] = []
        for _page in range(_PAGES):
            root = self._get(action, **values)
            if root is None:
                return found
            found += root.findall(f".//{member}/member")
            marker = root.findtext(".//Marker")
            if root.findtext(".//IsTruncated") != "true" or not marker:
                return found
            values["Marker"] = marker
        raise LiveError(f"{self.title} has a list there that does not end")

    def _caller(self) -> str:
        """Whose key this connection has. It must be of the account that was entered, or what is
        done here would be done in another one."""
        if self._own is None:
            root = self._get("GetCallerIdentity", _STS)
            account = None if root is None else root.findtext(".//Account")
            arn = None if root is None else root.findtext(".//Arn")
            if account != self._settings["account"] or not arn:
                raise LiveError("This key belongs to another AWS account than the one entered")
            if arn.endswith(":root"):
                raise LiveError("This is a key of the root user. Make an IAM user for TRUSTGRID")
            self._own = arn
        return self._own

    # Finding ------------------------------------------------------------------------------------
    def find(self, action: LiveAction, names: Sequence[str], ids: Sequence[str] = ()) -> list[Real]:
        own = self._caller()
        if action.kind == "key":
            return unique([self._key(name, own) for name in names if _KEY.fullmatch(name)])
        found = []
        for name in names:
            arn = _USER.fullmatch(name)
            if arn is not None and arn[1] == self._settings["account"]:
                real = self._user(action, arn[2], own)
                if real is not None and name in real.names:  # the path too
                    found.append(real)
        return unique(found)

    def read(self, action: LiveAction, thing_id: str, login: str) -> Real | None:
        own = self._caller()
        if action.kind == "key":
            return self._key(thing_id, own) if _KEY.fullmatch(thing_id) else None
        if not re.fullmatch(r"[\w+=,.@-]{1,64}", login, re.ASCII):
            return None
        real = self._user(action, login, own)
        return real if real is not None and real.id == thing_id else None  # made again since

    def _who(self, name: str) -> tuple[str, str]:
        """(the user's own id, its ARN)"""
        root = self._get("GetUser", UserName=name)
        user = None if root is None else root.find(".//User")
        if user is None:
            return "", ""
        user_id, arn = user.findtext("UserId") or "", user.findtext("Arn") or ""
        match = _USER.fullmatch(arn)
        if not user_id or match is None or match[1] != self._settings["account"]:
            raise LiveError(f"{self.title} answered with something that could not be read")
        return user_id, arn

    def _user(self, action: LiveAction, name: str, own: str) -> Real | None:
        user_id, arn = self._who(name)
        if not user_id:
            return None
        login, refuse = arn.rsplit("/", 1)[-1], None
        state: dict[str, Any]
        if action.action in ("disable_account", "enable_account"):
            attached = self._all("ListAttachedUserPolicies", "AttachedPolicies", UserName=login)
            denied = any(p.findtext("PolicyArn") == DENY_ALL for p in attached)
            state = {"enabled": not denied}
        else:
            profile = self._get("GetLoginProfile", UserName=login)
            if profile is None:
                state, refuse = {}, "This IAM user has no console password"
            else:
                asked = profile.findtext(".//PasswordResetRequired") == "true"
                state = {"must_change_password": asked}
        if arn == own:
            refuse = "This is the IAM user TRUSTGRID itself uses to reach AWS"
        return Real(
            system=self.kind,
            kind="account",
            id=user_id,
            login=login,
            shown=arn,
            state=state,
            names=(login, arn, user_id),
            refuse=refuse,
        )

    def _key(self, key_id: str, own: str) -> Real | None:
        used = self._call(_IAM, "GetAccessKeyLastUsed", False, AccessKeyId=key_id)
        if used.status in (400, 403, 404):  # which of these a key of nobody here gives is not
            return None  # written down. It is not acted on either way
        if used.status != 200:
            raise self._refused(used, "GetAccessKeyLastUsed")
        root = _parse(used.body)
        name = None if root is None else root.findtext(".//UserName")
        if not name:
            return None
        user_id, arn = self._who(name)
        if not user_id:
            return None
        for key in self._all("ListAccessKeys", "AccessKeyMetadata", UserName=name):
            if key.findtext("AccessKeyId") != key_id:
                continue
            mine = key_id == self._credential["access_key_id"] or arn == own
            return Real(
                system=self.kind,
                kind="key",
                id=key_id,
                login=key_id,
                shown=f"a key of {name}",
                state={"active": key.findtext("Status") == "Active"},
                names=(key_id, name, arn, user_id),
                refuse="TRUSTGRID itself uses the keys of this IAM user" if mine else None,
            )
        return None

    # Changing -----------------------------------------------------------------------------------
    def do(self, action: LiveAction, real: Real, *, undo: bool = False) -> None:
        if action.action in ("disable_account", "enable_account"):
            attach = (action.action == "disable_account") != undo
            self._change(
                "AttachUserPolicy" if attach else "DetachUserPolicy",
                UserName=real.login,
                PolicyArn=DENY_ALL,
            )
        elif action.action == "rotate_key":
            self._change(
                "UpdateAccessKey",
                UserName=real.names[1],
                AccessKeyId=real.id,
                Status="Active" if undo else "Inactive",
            )
        elif undo:
            raise LiveError(action.cannot_undo or "This cannot be undone")
        elif action.action == "reset_password":
            self._change("UpdateLoginProfile", UserName=real.login, PasswordResetRequired="true")
        else:
            raise LiveError(f"{self.title} has nothing like {action.action}")
