"""Recovery codes: one-time codes for a user who lost their authenticator app."""

import re
import secrets

COUNT = 8
_PLAIN = re.compile(r"[0-9a-f]{10}")


def generate_recovery_codes(count: int = COUNT) -> list[str]:
    """Distinct codes like `3f9a1-c0b7e`, easy to read out and type."""
    codes: set[str] = set()
    while len(codes) < count:
        raw = secrets.token_hex(5)
        codes.add(f"{raw[:5]}-{raw[5:]}")
    return sorted(codes, key=lambda _: secrets.randbits(32))


def normalize_recovery_code(text: str) -> str | None:
    """The code in its stored form, or None if it cannot be a recovery code. Case, spaces and
    the dash do not matter."""
    plain = text.strip().lower().replace("-", "")
    if not _PLAIN.fullmatch(plain):
        return None
    return f"{plain[:5]}-{plain[5:]}"
