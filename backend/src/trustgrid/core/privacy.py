"""Masking of personal data in log output (FND-11).

Email addresses lose their local part (alice@corp.example becomes a***@corp.example, so the
domain stays useful for support). IP addresses keep only a network prefix (203.0.113.45 becomes
203.0.*.*, and an IPv6 address keeps its first group). Everything the logger is given passes
through here, including the event name and exception text, and there is no switch to turn it off.

Masking only recognises addresses. It is a safety net, not a licence to log personal data: the
code still avoids logging values, row contents and request bodies.
"""

import ipaddress
import re
from typing import Any

_EMAIL = re.compile(
    r"(?P<first>[A-Za-z0-9._%+'-])[A-Za-z0-9._%+'-]*@(?P<domain>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})"
)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = re.compile(rf"(?<![\d.])({_OCTET}\.{_OCTET})\.{_OCTET}\.{_OCTET}(?!\.?\d)")
_IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{2,}(?!\.?[\w:])")


def _mask_email(match: re.Match[str]) -> str:
    return f"{match['first']}***@{match['domain']}"


def _mask_ipv6(match: re.Match[str]) -> str:
    text = match.group(0)
    if text.count(":") < 2:
        return text
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return text  # a time, a ratio or a MAC address, not an IPv6 address
    first = text.split(":", 1)[0]
    return f"{first}:*" if first else "::*"


def mask_text(text: str) -> str:
    """Mask every email address and IP address in `text`."""
    text = _EMAIL.sub(_mask_email, text)
    text = _IPV4.sub(r"\1.*.*", text)
    return _IPV6_CANDIDATE.sub(_mask_ipv6, text)


def mask_value(value: Any) -> Any:
    """Mask strings inside a value, looking into dicts, lists, tuples and sets.

    An object that is none of those is left alone unless its printed form holds personal data,
    in which case the masked text replaces it.
    """
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {key: mask_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [mask_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(mask_value(item) for item in value)
    if isinstance(value, set | frozenset):
        return [mask_value(item) for item in value]
    printed = str(value)
    masked = mask_text(printed)
    return value if masked == printed else masked
