"""Turn a parsed log record into the common event (TEL-02). Pure code: no database.

A record that cannot be made into a valid event is rejected with a short reason code, never
repaired by guessing:
  * an unreadable, far-future or implausibly old timestamp is rejected (a naive one is read in the
    time zone the caller names, UTC by default, and the event says so);
  * a record with no actor is rejected (every event needs someone to be about);
  * `outcome` stays "unknown" when the source does not say.
The vendor's own action name is kept as `source_action`; the event's `action` is a lower-case
snake_case name, and the vendor's sign-in events share the name `login` so rules and the
shared-account check see them whatever the source. The same goes for the few other things several
vendors have a name for and rules look at (_SAME_THING).

The id of an event is derived from its content, so sending the same file again adds nothing.
"""

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta, tzinfo
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import ValidationError

from trustgrid.ingest.logs.base import ParsedRecord
from trustgrid.ingest.logs.generic import PromptRecord
from trustgrid.schemas.event import (
    ActorType,
    Event,
    Outcome,
    SourceType,
    Surface,
)

MAX_RAW_BYTES = 16 * 1024  # a larger original is not stored with the event
FUTURE_TOLERANCE = timedelta(days=1)  # clocks drift; more than this ahead is not believable
EARLIEST = datetime(2000, 1, 1, tzinfo=UTC)
_MS_THRESHOLD = 100_000_000_000  # a number above this is milliseconds, not seconds
_US_THRESHOLD = 100_000_000_000_000  # ...and above this, microseconds

_SURFACE = {
    SourceType.IDP: Surface.IDENTITY,
    SourceType.CLOUD_AUDIT: Surface.CLOUD,
    SourceType.SAAS_AUDIT: Surface.SAAS,
    SourceType.ENDPOINT: Surface.ENDPOINT,
    SourceType.PROXY: Surface.NETWORK,
    SourceType.HYPERVISOR: Surface.HYPERVISOR,
    SourceType.AI_PLATFORM: Surface.AI,
    SourceType.BUILD: Surface.BUILD,
    SourceType.HR: Surface.HUMAN,
    SourceType.HELPDESK: Surface.HUMAN,
}

# What each vendor calls a person-type or a service-type actor. Anything else is "unknown": a
# role someone assumed (AWS AssumedRole) may be a person or a pipeline, and we do not guess.
_HUMAN_KINDS = frozenset({"user", "iamuser", "root", "human", "person", "member"})
_MACHINE_KINDS = frozenset(
    {
        "systemprincipal",
        "application",
        "serviceprincipal",
        "awsservice",
        "service",
        "serviceaccount",
        "client",
        "publicclientapp",
        "bot",
        "api_key",
        "oauth_client",
        "machine",
    }
)
_AI_KINDS = frozenset({"ai_agent", "aiagent"})
_MACHINE_NAME = re.compile(
    r"(\[bot\]$|\$$|^nt authority\\|^(nt service|window manager|font driver host)\\"
    # AWS and Okta call a service account a user; its name is how its owners say what it is.
    r"|(^|\\)(svc|service[-_]account)[-_.])",
    re.IGNORECASE,
)

# Sign-in events from every source become one action. The vendor's name stays in source_action.
_LOGIN_ACTIONS = frozenset(
    {
        "user_session_start",  # Okta
        "sign_in",  # Entra
        "login_success",
        "login_failure",  # Google Workspace
        "console_login",  # AWS
        "vim_event_user_login_session_event",
        "vim_event_bad_username_session_event",  # vCenter
    }
)

# One word for one thing, in the source's own kind only: the name on the right is Okta's, or the one
# the event words list gives. The id of an event is still made from the vendor's name, so logs sent
# before a name was added here are recognised when they are sent again.
_CONSENT = "app_oauth2_as_consent_grant"
_ROLE_GIVEN = "user_account_privilege_grant"
_CREATED = "user_lifecycle_create"
_PASSWORD_RESET = "user_account_reset_password"  # noqa: S105 # nosec B105 - an action name
_MFA_RESET = "user_mfa_factor_reset_all"
_SAME_THING = {
    SourceType.IDP: {
        "consent_to_application": _CONSENT,  # Entra
        "authorize": _CONSENT,  # Google Workspace
        "add_member_to_role": _ROLE_GIVEN,  # Entra
        "assign_role": _ROLE_GIVEN,  # Google Workspace, and the next one
        "grant_admin_privilege": _ROLE_GIVEN,
        "add_user": _CREATED,  # Entra
        "create_user": _CREATED,  # Google Workspace
        "reset_user_password": _PASSWORD_RESET,  # Entra, and the next one
        "reset_password_by_admin": _PASSWORD_RESET,
        "change_password": _PASSWORD_RESET,  # Google Workspace: an admin set it
        "admin_deleted_security_info": _MFA_RESET,  # Entra
        "unenroll_user_from_strong_auth": _MFA_RESET,  # Google Workspace
    },
    SourceType.HYPERVISOR: dict.fromkeys(  # ESXi: ways in opened, or a protection taken away
        (
            "esx_audit_ssh_enabled",
            "esx_audit_shell_enabled",
            "esx_audit_lockdownmode_disabled",
            "esx_audit_net_firewall_disabled",
            "esx_audit_net_firewall_config_changed",
        ),
        "host_config_changed",
    ),
}

# Entra logs a prompt that was not approved as a failed sign-in with this code. The details say how
# it failed; a wrong code that somebody typed is no answer to a prompt.
_PROMPT_DENIED = "user_mfa_okta_verify_deny_push"
_ENTRA_MFA_NOT_PASSED = 500121
_TYPED_CODE = re.compile(r"code|token", re.IGNORECASE)

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NOT_NAME = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class Rejected:
    """Why a record was not turned into an event. `field` names the field, never its value."""

    reason: str
    field: str | None = None


def action_name(vendor_name: str) -> str | None:
    """`user.session.start` -> `user_session_start`; `GetObject` -> `get_object`. None if nothing
    usable is left. At most 64 characters, starting with a letter."""
    snake = _NOT_NAME.sub("_", _CAMEL.sub("_", vendor_name).lower()).strip("_")
    if not snake:
        return None
    if not snake[0].isalpha():
        snake = f"event_{snake}"
    return snake[:64].rstrip("_") or None


@lru_cache(
    maxsize=4096
)  # a source uses a few dozen names; a hostile one cannot grow this past 4096
def canonical_action(vendor_name: str) -> str | None:
    name = action_name(vendor_name)
    return "login" if name in _LOGIN_ACTIONS else name


@lru_cache(maxsize=8192)  # a source has a few thousand actors; a hostile one cannot grow this
def actor_type(kind: str | None, name: str | None) -> ActorType:
    word = (kind or "").strip().lower().replace(" ", "")
    machine_name = bool(name and _MACHINE_NAME.search(name))
    if word in _HUMAN_KINDS:
        return ActorType.MACHINE if machine_name else ActorType.HUMAN
    if word in _AI_KINDS:  # what the source says outright counts for more than the name
        return ActorType.AI_AGENT
    if word in _MACHINE_KINDS or machine_name:
        return ActorType.MACHINE
    return ActorType.UNKNOWN


def _prompt_denied(record: ParsedRecord) -> bool:
    if record.action != "sign_in" or record.attributes.get("error_code") != _ENTRA_MFA_NOT_PASSED:
        return False
    return not _TYPED_CODE.search(str(record.attributes.get("failure_details") or ""))


def _target(record: ParsedRecord, action: str) -> dict[str, str] | None:
    """What was acted on. Google Workspace names the console as the target and the account or app
    in a parameter; rules follow the account."""
    account = record.attributes.get("USER_EMAIL")
    if isinstance(account, str) and account.strip() and action.startswith("user_"):
        return {"type": "user", "id": account.strip()}
    app = record.attributes.get("app_name")
    if action == _CONSENT and isinstance(app, str) and app.strip():
        return {"type": "application", "id": app.strip()}
    if not record.target_id:
        return None
    return {"type": record.target_type or "unknown", "id": record.target_id}


def zone_named(name: str) -> tzinfo | None:
    """A time zone from its IANA name (`Europe/Paris`) or `UTC`; None if there is no such zone."""
    if name.strip().upper() in {"UTC", "Z", "GMT"}:
        return UTC
    try:
        return ZoneInfo(name.strip())
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return None


def to_utc_time(value: str | int | float, zone: tzinfo = UTC) -> tuple[datetime, bool] | Rejected:
    """The moment as UTC, and whether the source gave no zone (so `zone` was assumed)."""
    assumed = False
    try:
        if isinstance(value, int | float):
            moment = datetime.fromtimestamp(_scaled(float(value)), UTC)
        else:
            moment = _from_text(value.strip())
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=zone)
                assumed = True
    except (ValueError, OverflowError, OSError):
        return Rejected("bad_timestamp", "timestamp")
    return moment.astimezone(UTC), assumed


def _from_text(text: str) -> datetime:
    if text.lstrip("-").replace(".", "", 1).isdigit():  # "1764590400" or "1764590400.5"
        return datetime.fromtimestamp(_scaled(float(text)), UTC)
    cleaned = text.replace("Z", "+00:00") if text.endswith(("Z", "z")) else text
    return datetime.fromisoformat(cleaned)


def _scaled(seconds: float) -> float:
    if seconds >= _US_THRESHOLD:
        return seconds / 1_000_000
    if seconds >= _MS_THRESHOLD:
        return seconds / 1000
    return seconds


def _dump(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def event_id(
    organization_id: str, source_id: str, parser: str, record: ParsedRecord, action: str, raw: str
) -> str:
    """The same record from the same source in the same organization always gets the same id.
    `raw` is the record's original as text (see `_dump`). The attributes are not part of it when
    there is an original: they are read from it, so they add nothing."""
    parts = [organization_id, source_id, parser, action, record.target_id or "", raw]
    if record.raw is None:
        parts += [str(record.timestamp), record.actor_id or "", _dump(record.attributes)]
    h = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-5{h[13:16]}-8{h[17:20]}-{h[20:32]}"  # shaped like a UUID


def normalize(
    record: ParsedRecord,
    *,
    parser: str,
    source_id: str,
    organization_id: str,
    now: datetime,
    zone: tzinfo = UTC,
    synthetic: bool = False,
    prompt_mac: Callable[[str], str] | None = None,
) -> Event | Rejected:
    """The event for a parsed record, or the reason it was rejected. Never raises. `prompt_mac` is
    the keyed hash for AI prompts; without one an event says nothing about its prompt's identity."""
    try:
        source_type = SourceType(record.source_type)
    except ValueError:
        return Rejected("unknown_source_type", "source_type")
    moment = to_utc_time(record.timestamp, zone)
    if isinstance(moment, Rejected):
        return moment
    when, assumed = moment
    if when > now + FUTURE_TOLERANCE:
        return Rejected("timestamp_in_future", "timestamp")
    if when < EARLIEST:
        return Rejected("timestamp_too_old", "timestamp")
    actor_id = (record.actor_id or record.actor_name or "").strip()
    if not actor_id:
        return Rejected("missing_actor", "actor")
    action = canonical_action(record.action)
    if action is None:
        return Rejected("bad_action", "action")
    if isinstance(record, PromptRecord) and record.prompt and prompt_mac:
        # Before the id is made: two prompts in one second are two events.
        hashed = {**record.attributes, "prompt_hash": prompt_mac(record.prompt)}
        record = replace(record, attributes=hashed, prompt=None)
    name = (record.actor_name or actor_id).strip()
    word = _SAME_THING.get(source_type, {}).get(action, action)
    if source_type is SourceType.IDP and _prompt_denied(record):
        word = _PROMPT_DENIED
    raw_text = record.raw if isinstance(record.raw, str) else _dump(record.raw)
    dropped = record.raw is not None and len(raw_text) > MAX_RAW_BYTES
    raw = None if dropped or record.raw is None else record.raw
    attributes: dict[str, Any] = {**record.attributes, "source_action": record.action}
    if assumed:
        attributes["time_zone_assumed"] = getattr(zone, "key", "UTC")
    if dropped:
        attributes["raw_dropped"] = "too_large"
    try:
        return Event.model_validate(
            {
                "id": event_id(organization_id, source_id, parser, record, action, raw_text),
                "ts": when,
                "source_type": source_type,
                "source_id": source_id,
                "surface": _SURFACE[source_type],
                "actor": {
                    "id": actor_id,
                    "type": actor_type(record.actor_kind, name),
                    "name": name,
                },
                "action": word,
                "target": _target(record, word),
                "outcome": record.outcome or Outcome.UNKNOWN,
                "src_ip": record.src_ip,
                "device_id": record.device_id,
                "session_id": record.session_id,
                "geo": (
                    {"country": record.country, "city": record.city}
                    if record.country or record.city
                    else None
                ),
                "attributes": attributes,
                "raw": raw,
                "synthetic": synthetic,
            }
        )
    except ValidationError as error:
        # Field names only: the message would repeat the value that was wrong.
        first = error.errors()[0]["loc"]
        return Rejected("invalid_event", ".".join(str(part) for part in first) or None)
