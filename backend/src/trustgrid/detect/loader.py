"""Read a rule from YAML text, and say where it is wrong (TEL-05). Pure code.

Every problem comes back with the line of the YAML that caused it, so the person editing the file
can go straight there. Nothing in the text is ever run: it is parsed with the safe loader. The
length and the depth are limited, so that no text keeps a thread busy (core/safe_yaml.py).
"""

import hashlib
from dataclasses import dataclass, field
from typing import Any

import yaml
from pydantic import TypeAdapter, ValidationError

from trustgrid.core.safe_yaml import BoundedLoader, TooDeepError
from trustgrid.detect.rule import AnyRule as AnyRule  # other modules import it from here
from trustgrid.detect.rule import Rule

MAX_RULE_BYTES = 16 * 1024  # the longest rule that ships has 3.5 KB; time grows with the length
MAX_ERRORS = 50  # finding the line of each takes time, and nobody reads more
_ADAPTER: TypeAdapter[AnyRule] = TypeAdapter(Rule)


@dataclass(frozen=True)
class RuleError:
    line: int  # 1-based; 0 when the problem is not in one place
    path: str  # e.g. "steps.1.match"
    message: str


@dataclass(frozen=True)
class LoadedRule:
    rule: AnyRule
    text: str
    version: str  # the first 12 characters of the SHA-256 of the text


@dataclass
class LoadResult:
    loaded: LoadedRule | None = None
    errors: list[RuleError] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.loaded is not None


def version_of(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _line_at(node: yaml.Node | None, path: tuple[str | int, ...]) -> int:
    """The line of the value at `path` in the document, or of the nearest part that exists."""
    line = 1 if node is None else node.start_mark.line + 1
    current = node
    for part in path:
        if isinstance(current, yaml.MappingNode):
            found = next(
                (
                    (k, v)
                    for k, v in current.value
                    if isinstance(k, yaml.ScalarNode) and k.value == str(part)
                ),
                None,
            )
            if found is None:
                return line
            line = found[0].start_mark.line + 1
            current = found[1]
        elif isinstance(current, yaml.SequenceNode) and isinstance(part, int):
            if part >= len(current.value):
                return line
            current = current.value[part]
            line = current.start_mark.line + 1
        else:
            return line
    return line


def _written(node: yaml.Node | None, path: tuple[str | int, ...]) -> tuple[str | int, ...]:
    """The path as the file has it. A single value is read as a list of one, so its position is
    not in the file: `match.0.action` is `match.action` there."""
    found: list[str | int] = []
    current = node
    for part in path:
        if isinstance(part, int):
            if not isinstance(current, yaml.SequenceNode):
                continue
            current = current.value[part] if part < len(current.value) else None
        elif isinstance(current, yaml.MappingNode):
            current = next((v for k, v in current.value if k.value == part), None)
        found.append(part)
    return tuple(found)


class _Alias(yaml.MarkedYAMLError):
    pass


class _Loader(BoundedLoader):
    """No anchors and no aliases: a few of them blow a small file up into a huge structure."""

    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            raise _Alias(
                problem="anchors and aliases (&, *) are not allowed in a rule",
                problem_mark=event.start_mark,
            )
        node: yaml.Node | None = super().compose_node(parent, index)
        return node


def load_rule_text(text: str) -> LoadResult:
    """Parse and check one rule. Never raises."""
    if len(text.encode(errors="replace")) > MAX_RULE_BYTES:
        return LoadResult(
            errors=[RuleError(0, "", f"a rule file is at most {MAX_RULE_BYTES} bytes")]
        )
    try:
        loader = _Loader(text)
        document = loader.get_single_node()
        data: Any = None if document is None else loader.construct_document(document)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        problem = getattr(error, "problem", None) or "not valid YAML"
        if not isinstance(error, _Alias | TooDeepError):
            problem = f"not valid YAML: {problem}"
        return LoadResult(errors=[RuleError(mark.line + 1 if mark else 0, "", problem)])
    except (RecursionError, ValueError):
        return LoadResult(errors=[RuleError(0, "", "not valid YAML")])
    if not isinstance(data, dict):
        return LoadResult(errors=[RuleError(1, "", "a rule is a YAML mapping (key: value lines)")])
    try:
        rule = _ADAPTER.validate_python(data)
    except ValidationError as error:
        return LoadResult(errors=_errors_of(error, document, data.get("type")))
    return LoadResult(loaded=LoadedRule(rule, text, version_of(text)))


def _errors_of(error: ValidationError, document: yaml.Node | None, tag: object) -> list[RuleError]:
    found: list[RuleError] = []
    items = error.errors()
    more, items = len(items) - MAX_ERRORS, items[:MAX_ERRORS]
    explained = any("steps" in tuple(i["loc"])[:-1] for i in items)
    for item in items:
        if item["type"] == "too_short" and explained and tuple(item["loc"])[-1] == "steps":
            continue  # "at least 2 steps" is only noise when a step is already reported
        location: tuple[str | int, ...] = tuple(p for p in item["loc"] if p != "[key]")
        if location and location[0] == tag:  # the union's own label, not a field
            location = location[1:]
        location = _written(document, location)
        if str(item["type"]).startswith("union_tag"):
            location = ("type",)
            message = "type must be threshold, sequence, baseline or first_seen"
        else:
            message = str(item["msg"]).removeprefix("Value error, ")
        if item["type"] == "missing":
            message = "this is required"
        elif item["type"] == "extra_forbidden":
            message = "not a known setting for this kind of rule"
        found.append(
            RuleError(
                _line_at(document, location),
                ".".join(str(p) for p in location),
                message,
            )
        )
    found.sort(key=lambda e: (e.line, e.path))
    if more > 0:
        found.append(RuleError(0, "", f"and {more} more problems"))
    return found
