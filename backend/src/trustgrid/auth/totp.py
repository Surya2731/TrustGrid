"""One-time codes from an authenticator app (RFC 6238 TOTP, SHA-1, 6 digits, 30 seconds).

Written with the standard library only. A code is accepted one step either side of now to allow
for clock drift, and a step that was used once is never accepted again.
"""

import base64
import hashlib
import hmac
import re
import secrets
import struct
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
_CODE = re.compile(r"[0-9]{6}")


def new_secret() -> str:
    """A fresh 160-bit secret, base32 without padding (what authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def step_of(unix_seconds: float) -> int:
    return int(unix_seconds // STEP_SECONDS)


def code_at(secret: str, step: int) -> str:
    padded = secret + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()  # noqa: S324
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 10**DIGITS
    return f"{number:0{DIGITS}d}"


def verify_code(secret: str, code: str, now_step: int, last_step: int | None) -> int | None:
    """The step the code belongs to if it is right and not used before, otherwise None. The caller
    must record the returned step (and refuse a replay of it) before treating the code as used."""
    if not _CODE.fullmatch(code):
        return None
    matched: int | None = None
    for step in (now_step - 1, now_step, now_step + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(code_at(secret, step), code) and matched is None:
            matched = step  # no early exit: every candidate is compared
    return matched


def provisioning_uri(secret: str, *, issuer: str, account: str) -> str:
    """The otpauth:// address an authenticator app reads from a QR code."""
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer, safe='')}"
