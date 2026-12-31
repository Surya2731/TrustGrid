"""Turn the AWS credential report and the Entra registration report into MFA rows (IDN-07).

Each source row becomes rows of our own MFA layout (source, external_id, method, active), which
are then validated like any other. Neither report contains a secret, a phone number or a key.

AWS: `mfa_active` says whether the user has MFA but not which kind, so true is the method "other"
(MFA of a kind the source does not report) and false is "none". Anything else (N/A, a missing
column value) gives a row with no method, which the importer reports instead of guessing.

Entra (Graph userRegistrationDetails): `methodsRegistered` is translated below. Ways of signing in
that are not a second factor (temporary access pass, security questions, a password) are left
out; a user with none of the others is "none". A name we do not know is "other".
"""

from typing import Any

_ENTRA_METHODS = {
    "mobilephone": "sms",
    "alternatemobilephone": "sms",
    "officephone": "voice",
    "email": "email",
    "fido2": "fido2",
    "windowshelloforbusiness": "passkey",
    "microsoftauthenticatorpush": "push",
    "microsoftauthenticatorpasswordless": "push",
    "softwareonetimepasscode": "totp",
    "hardwareonetimepasscode": "hardware_otp",
}
_NOT_MFA = frozenset({"temporaryaccesspass", "securityquestion", "password", "passwordless"})


def _base(record: dict[str, Any], key: str, source: str) -> dict[str, Any]:
    row: dict[str, Any] = {"source": source}
    if record.get(key) is not None:
        row["external_id"] = record[key]
    return row


def expand_aws_mfa(record: dict[str, Any], source: str) -> list[dict[str, Any]]:
    row = _base(record, "arn", source)
    flag = str(record.get("mfa_active", "")).strip().lower()
    if flag == "true":
        return [{**row, "method": "other", "active": "true"}]
    if flag == "false":
        return [{**row, "method": "none"}]
    return [row]


def expand_entra_mfa(record: dict[str, Any], source: str) -> list[dict[str, Any]]:
    row = _base(record, "id", source)
    registered = record.get("methodsRegistered")
    if not isinstance(registered, list):
        return [row]  # no list to read: reported as a row with no method
    methods: list[str] = []
    for name in registered:
        key = str(name).strip().lower()
        if key in _NOT_MFA:
            continue
        method = _ENTRA_METHODS.get(key, "other")
        if method not in methods:
            methods.append(method)
    if not methods:
        return [{**row, "method": "none"}]
    return [{**row, "method": m, "active": "true"} for m in methods]
