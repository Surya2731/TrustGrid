"""Read a playbook from YAML text, and say where it is wrong (RSP-01). Pure code.

The same care as for detection rules (detect/loader.py): a size limit, the safe loader, no anchors
or aliases, a model that refuses every key it does not know, and every problem with its line.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

from trustgrid.core.safe_yaml import BoundedLoader
from trustgrid.detect.loader import version_of
from trustgrid.incidents.priority import RANK
from trustgrid.response.conditions import LABELS, SURFACES, Condition, ConditionError, parse
from trustgrid.response.fields import TARGET_FIELDS, TARGET_TEXT
from trustgrid.response.simulated import ADAPTERS

MAX_BYTES = 16 * 1024  # twenty steps with long texts are half of it
MAX_STEPS = 20
MAX_TIMEOUT = 300
DEFAULT_TIMEOUT = 30
ID = r"[A-Za-z][A-Za-z0-9_-]{1,39}"
CHANNEL = r"[a-z0-9][a-z0-9-]{0,39}"
MESSAGE_FIELDS = ("reference", "severity", "status", "priority")  # nothing that names a person
_ACTIONS = {a.action: a for a in ADAPTERS}
_ID_LINE = re.compile(rf"^id:[ \t]*[\"']?({ID})[\"']?[ \t]*(?:#.*)?$", re.MULTILINE)
_NULL = "tag:yaml.org,2002:null"
_SECONDS = re.compile(r"([0-9]{1,6})\s*(s|m)?")
_IN_TEXT = re.compile(r"\$\{\s*incident\.([a-z_]+)\s*\}")


def _as_list(value: Any) -> Any:
    return [value] if isinstance(value, str) else value


def _timeout(value: Any) -> Any:
    """`30s`, `2m` or a number of seconds."""
    if isinstance(value, bool):  # which Python takes for a number
        raise ValueError("a time is written 30s or 2m")
    if isinstance(value, str) and (found := _SECONDS.fullmatch(value.strip())):
        return int(found[1]) * (60 if found[2] == "m" else 1)
    return value


def _condition(value: Any) -> Any:
    if isinstance(value, Condition):
        return value
    if not isinstance(value, str):
        raise ValueError("a condition is one line of text")
    return parse(value)


def _target(value: Any) -> Any:
    """The name in ${incident.name}."""
    if not isinstance(value, str) or not (found := TARGET_TEXT.fullmatch(value.strip())):
        raise ValueError(
            "a target is written ${incident.<field>}, with one of " + ", ".join(TARGET_FIELDS)
        )
    if found[1] not in TARGET_FIELDS:
        raise ValueError(f"no target {found[1]}: use one of {', '.join(TARGET_FIELDS)}")
    return found[1]


def _message(value: str) -> str:
    for name in _IN_TEXT.findall(value):
        if name not in MESSAGE_FIELDS:
            raise ValueError(f"a message can hold only {', '.join(MESSAGE_FIELDS)}, not {name}")
    if "${" in _IN_TEXT.sub("", value):
        raise ValueError("${...} in a message must be a field of the incident")
    return value


def filled(message: str, incident: Mapping[str, Any]) -> str:
    """A message with the incident's fields in it."""
    return _IN_TEXT.sub(lambda m: str(incident[m[1]]), message)


Severity = Literal["low", "medium", "high", "critical"]
Listed = Annotated[list[str], BeforeValidator(_as_list), Field(min_length=1, max_length=50)]
OnError = Literal["stop", "continue"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)


class Trigger(_Strict):
    """Every part that is given must fit the incident. `rule` and `label` are one part: any of
    them is enough."""

    incident_severity: Annotated[
        list[Severity], BeforeValidator(_as_list), Field(min_length=1, max_length=4)
    ]
    surface: Listed | None = None
    rule: Listed | None = None
    label: Listed | None = None

    @model_validator(mode="after")
    def _known(self) -> "Trigger":
        for given, known, what in (
            (self.surface, SURFACES, "surface"), (self.label, LABELS, "label")
        ):  # fmt: skip
            for value in given or ():
                if value not in known:
                    raise ValueError(f"no {what} {value}: use one of {', '.join(known)}")
        return self

    def fits(self, incident: dict[str, Any]) -> bool:
        if incident["severity"] not in self.incident_severity:
            return False
        if self.surface and not set(self.surface) & set(incident["surfaces"]):
            return False
        named = {r.upper() for r in self.rule or ()} | set(self.label or ())
        return not named or bool(
            named & ({r.upper() for r in incident["rules"]} | set(incident["labels"]))
        )

    def words(self) -> str:
        def either(values: list[str]) -> str:
            return values[0] if len(values) == 1 else f"{', '.join(values[:-1])} or {values[-1]}"

        severities = sorted(self.incident_severity, key=lambda s: RANK[s])
        text = f"A {either(list(severities))} incident"
        if self.surface:
            text += f" on the {either(self.surface)} surface"
        parts = []
        if self.rule:
            parts.append(f"an alert of {either(self.rule)}")
        if self.label:
            parts.append(f"signs of {either([v.replace('_', ' ') for v in self.label])}")
        return text + (f" with {either(parts)}" if parts else "")


class Step(_Strict):
    action: str
    name: str = Field(default="", max_length=120)
    target: Annotated[str, BeforeValidator(_target)] | None = None
    when: Annotated[Condition, BeforeValidator(_condition)] | None = None
    timeout: Annotated[int, BeforeValidator(_timeout), Field(ge=1, le=MAX_TIMEOUT)] = (
        DEFAULT_TIMEOUT
    )
    on_error: OnError | None = None  # None: as the playbook says
    channel: Annotated[str, Field(pattern=f"^{CHANNEL}$")] | None = None
    message: str | None = Field(default=None, min_length=1, max_length=300)

    @model_validator(mode="after")
    def _fits_its_action(self) -> "Step":
        adapter = _ACTIONS.get(self.action)
        if adapter is None:
            raise ValueError(f"no action {self.action}: use one of {', '.join(sorted(_ACTIONS))}")
        if adapter.target_kind == "none":
            if self.channel is None or self.target is not None:
                raise ValueError(f"{self.action} needs a channel, and no target")
            if self.message is not None:
                _message(self.message)
        elif self.target is None or self.channel is not None or self.message is not None:
            raise ValueError(f"{self.action} needs a target, and no channel or message")
        elif adapter.target_kind not in TARGET_FIELDS[self.target]:
            raise ValueError(
                f"{self.action} acts on {adapter.noun}, which "
                f"${{incident.{self.target}}} does not give"
            )
        return self

    @property
    def title(self) -> str:
        return self.name.strip() or _ACTIONS[self.action].title


class Playbook(_Strict):
    id: str = Field(pattern=f"^{ID}$")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    mode: Literal["manual", "auto"] = "manual"
    trigger: Trigger
    on_error: OnError = "stop"
    steps: list[Step] = Field(min_length=1, max_length=MAX_STEPS)

    @model_validator(mode="after")
    def _names_differ(self) -> "Playbook":
        seen = set()
        for step in self.steps:
            if step.title in seen:
                raise ValueError(f"two steps are called '{step.title}': give them a name each")
            seen.add(step.title)
        return self

    def step(self, title: str) -> Step | None:
        return next((s for s in self.steps if s.title == title), None)

    def stops_after(self, step: Step) -> bool:
        return (step.on_error or self.on_error) == "stop"


@dataclass(frozen=True)
class Loaded:
    """What a file gave: a playbook, or what is wrong with it."""

    id: str | None  # of a broken file too, where it can be read
    version: str
    playbook: Playbook | None = None
    problem: str | None = None


def _broken(text: str, line: int, message: str) -> Loaded:
    found = _ID_LINE.search(text[:MAX_BYTES])
    where = f"line {line}: " if line else ""
    return Loaded(found[1] if found else None, version_of(text), problem=(where + message)[:500])


def _line(node: yaml.Node | None, path: tuple[str | int, ...]) -> int:
    """The line of the value at that path, or of the nearest part of it that is there."""
    line = 1 if node is None else node.start_mark.line + 1
    for part in path:
        if isinstance(node, yaml.MappingNode):
            pair = next((p for p in node.value if p[0].value == part), None)
            if pair is None:
                return line
            line, node = pair[0].start_mark.line + 1, pair[1]
        elif isinstance(node, yaml.SequenceNode) and isinstance(part, int):
            if part >= len(node.value):
                return line
            node = node.value[part]
            line = node.start_mark.line + 1
        else:
            return line
    return line


class _Trick(Exception):  # noqa: N818 - never leaves this module
    def __init__(self, line: int, message: str) -> None:
        super().__init__(message)
        self.line, self.message = line, message


class _Loader(BoundedLoader):
    """The bounded safe loader without anchors, which blow a small file up into a huge one, and
    without two keys of one name, of which YAML silently keeps the last. Neither belongs in a file
    that says what may be switched off. One pass over the text: a hostile one is slow to read."""

    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            mark = event.start_mark
            raise _Trick(mark.line + 1 if mark else 0, "anchors and aliases (&, *) are not allowed")
        node: yaml.Node | None = super().compose_node(parent, index)
        if isinstance(node, yaml.MappingNode):
            seen = set()
            for key, value in node.value:
                line = key.start_mark.line + 1
                if not isinstance(key, yaml.ScalarNode):
                    raise _Trick(line, "a key must be a plain word")
                if key.value == "<<":
                    raise _Trick(line, "merging with << is not allowed")
                if key.value in seen:
                    raise _Trick(line, f"{key.value} is given twice")
                seen.add(key.value)
                if value.tag == _NULL:  # `when:` without a condition would mean: always
                    raise _Trick(line, f"{key.value} is empty: give it a value or leave it out")
        return node


def load(text: str) -> Loaded:
    """Parse and check one playbook. Never raises: one bad file must not cost us the others."""
    try:
        return _load(text)
    except Exception:  # noqa: BLE001 - a way to be wrong that nobody thought of
        return _broken(text, 0, "not a valid playbook")


def _load(text: str) -> Loaded:
    if len(text.encode(errors="replace")) > MAX_BYTES:
        return _broken(text[:MAX_BYTES], 0, f"a playbook file is at most {MAX_BYTES} bytes")
    try:
        loader = _Loader(text)
        document = loader.get_single_node()
        data: Any = None if document is None else loader.construct_document(document)
    except _Trick as error:
        return _broken(text, error.line, error.message)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        problem = getattr(error, "problem", None) or "it cannot be read"
        return _broken(text, mark.line + 1 if mark else 0, f"not valid YAML: {problem}")
    except (RecursionError, ValueError):
        return _broken(text, 0, "not valid YAML")
    if not isinstance(data, dict):
        return _broken(text, 1, "a playbook is a YAML mapping (key: value lines)")
    try:
        playbook = Playbook.model_validate(data)
    except ValidationError as error:
        first = min(error.errors(), key=lambda e: (_line(document, tuple(e["loc"])), str(e["loc"])))
        path = tuple(first["loc"])
        message = str(first["msg"]).removeprefix("Value error, ")
        if first["type"] == "missing":
            message = "this is required"
        elif first["type"] == "extra_forbidden":
            message = "not a known setting"
        where = ".".join(str(p) for p in path)
        more = error.error_count() - 1
        tail = f" (and {more} more)" if more else ""
        return _broken(
            text, _line(document, path), f"{where + ': ' if where else ''}{message}{tail}"
        )
    except (ConditionError, RecursionError):  # not reached: the model turns these into its own
        return _broken(text, 0, "not a valid playbook")
    return Loaded(playbook.id, version_of(text), playbook)
