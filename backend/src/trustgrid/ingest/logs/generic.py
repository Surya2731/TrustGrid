"""Our own format, for a source that has no parser of its own (TEL-01): help desk, AI platform,
build system, HR, hypervisor network and anything else that can write JSON.

One JSON object per line, in the shape of the common event (schemas/event.py):

    {"ts": "2026-12-01T09:00:00Z", "source_type": "helpdesk", "action": "mfa_reset",
     "actor": {"id": "agent.lee@corp.example", "type": "human", "name": "Agent Lee"},
     "target": {"type": "user", "id": "ann@corp.example"}, "outcome": "success",
     "src_ip": "10.0.4.7", "device_id": "WS-LEE", "session_id": "s-1",
     "geo": {"country": "US", "city": "Austin"}, "attributes": {"ticket": "INC-1001"}}

* `ts`, `source_type`, `action` and `actor.id` are needed; the rest is optional.
* `source_type` is one of the event schema's: idp, cloud_audit, saas_audit, endpoint, proxy,
  hypervisor, ai_platform, build, hr, helpdesk.
* `actor.type` is human, machine or ai_agent. `outcome` is success or failure.
* `attributes` holds text, numbers, true and false; anything nested stays in `raw` only.

An AI prompt goes in `attributes.prompt` (or `prompt`, or a chat's `messages`), as text or as a
list of parts of which the text ones are read. It is hashed and
cut down on the way in and stored nowhere (TEL-14; ingest/prompts.py). For that reason an AI record
is treated the other way round from all others: only the fields named here are kept, and no `raw`.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from trustgrid.ingest.logs.base import (
    JsonLogParser,
    MissingFieldError,
    Outcome,
    ParsedRecord,
    clean,
    dig,
    first,
    ip,
    required,
    stamp,
    text,
)
from trustgrid.ingest.prompts import TOPICS, snippet, topics
from trustgrid.schemas.event import SourceType

MAX_ATTRIBUTES = 50
_KINDS = frozenset(kind.value for kind in SourceType)
_OUTCOMES: dict[str, Outcome] = {"success": "success", "failure": "failure"}
_ATTRIBUTE = re.compile(r"[a-z][a-z0-9_]{0,63}", re.I)
# What an AI record may say besides its prompt, and what a name in it looks like: a word or an
# address, not a sentence somebody typed.
_AI_NAMES = ("model", "application", "workspace", "role", "request_id", "conversation_id")
_AI_NUMBERS = ("tokens", "input_tokens", "output_tokens")
_AI_NAME = re.compile(r"[\w.:/@\\+-]{1,128}")
_AI_ACTION = re.compile(r"[A-Za-z][\w.]{0,63}")


@dataclass(frozen=True)
class PromptRecord(ParsedRecord):
    """A record with a prompt in it. `normalize` turns `prompt` into a hash; nothing stores it,
    and it is not shown when the record is printed."""

    prompt: str | None = field(default=None, repr=False)


def _said(content: Any, depth: int = 6) -> str:
    """The text of a prompt however it is packed: plain, a list of parts ({"type": "text", "text":
    ...}, pictures left out), or a chat, of which only the user's side is the prompt."""
    if isinstance(content, str):
        return content.strip()
    if depth == 0:
        return ""
    if isinstance(content, list):
        return "\n".join(filter(None, (_said(part, depth - 1) for part in content)))
    if not isinstance(content, Mapping):
        return ""
    if str(content.get("role") or "user").lower() != "user":
        return ""
    for name in ("text", "content", "parts", "messages"):
        if found := _said(content.get(name), depth - 1):
            return found
    return ""


def _prompt(item: Mapping[str, Any]) -> str | None:
    inner = item.get("attributes")
    for holder in (item, inner if isinstance(inner, Mapping) else {}):
        for name in ("prompt", "messages"):
            if found := _said(holder.get(name)):
                return found
    return None


def _mentions_prompt(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any("prompt" in str(k).lower() or _mentions_prompt(v) for k, v in value.items())
    return isinstance(value, list) and any(_mentions_prompt(v) for v in value)


def _name(value: Any) -> str | None:
    found = text(value)
    return found if found is not None and _AI_NAME.fullmatch(found) else None


def _ai_attributes(item: Mapping[str, Any], prompt: str | None) -> dict[str, Any]:
    given = item.get("attributes")
    given = given if isinstance(given, Mapping) else {}
    kept: dict[str, Any] = {name: _name(given.get(name)) for name in _AI_NAMES}
    for name in _AI_NUMBERS:
        number = given.get(name)
        if isinstance(number, int | float) and not isinstance(number, bool):
            kept[name] = number
    if prompt is not None:
        kept["prompt_snippet"] = snippet(prompt)
        kept["prompt_topics"] = ",".join(topics(prompt))
    else:  # a gateway may have worked the topics out already and kept the prompt to itself
        said = str(given.get("prompt_topics", "")).replace(" ", "").split(",")
        kept["prompt_topics"] = ",".join(name for name in TOPICS if name in said)
    return clean(kept)


class TrustgridJsonParser(JsonLogParser):
    name = "trustgrid_json"
    source_type = SourceType.HELPDESK  # each record names its own; this is only the first use
    description = "TRUSTGRID JSON: help desk, AI platform, build, HR and others, one event per line"

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        kind = str(required(text(item.get("source_type")), "source_type")).lower()
        result = text(item.get("outcome"))
        actor_id = text(dig(item, "actor.id"))
        common: dict[str, Any] = {
            "line": line,
            "source_type": kind,
            "timestamp": required(stamp(item.get("ts")), "ts"),
            "action": required(text(item.get("action")), "action"),
            "actor_kind": text(dig(item, "actor.type")),
            "outcome": _OUTCOMES.get(result.lower()) if result else None,
            "src_ip": ip(item.get("src_ip")),
        }
        prompt = _prompt(item)
        if kind == SourceType.AI_PLATFORM or prompt is not None or _mentions_prompt(item):
            if not _AI_ACTION.fullmatch(common["action"]):
                raise MissingFieldError("action")
            target = _name(dig(item, "target.id"))
            return [
                PromptRecord(
                    **common,
                    actor_id=_name(actor_id),
                    actor_name=_name(dig(item, "actor.name")) or _name(actor_id),
                    target_type=_name(dig(item, "target.type")) if target else None,
                    target_id=target,
                    device_id=_name(item.get("device_id")),
                    session_id=_name(item.get("session_id")),
                    country=_name(dig(item, "geo.country")),
                    attributes=_ai_attributes(item, prompt),
                    raw=None,
                    prompt=prompt,
                )
            ]
        given = item.get("attributes")
        attributes = {
            str(key).lower(): value
            for key, value in (given.items() if isinstance(given, dict) else ())
            if isinstance(value, str | int | float) and _ATTRIBUTE.fullmatch(str(key))
        }
        return [
            ParsedRecord(
                **common,
                actor_id=actor_id,
                actor_name=first(dig(item, "actor.name"), actor_id),
                target_type=text(dig(item, "target.type")),
                target_id=text(dig(item, "target.id")),
                device_id=text(item.get("device_id")),
                session_id=text(item.get("session_id")),
                country=text(dig(item, "geo.country")),
                city=text(dig(item, "geo.city")),
                attributes=clean(dict(list(attributes.items())[:MAX_ATTRIBUTES])),
                # A record we cannot place may be an AI one with a typo: its original is not kept.
                raw=item if kind in _KINDS else None,
            )
        ]
