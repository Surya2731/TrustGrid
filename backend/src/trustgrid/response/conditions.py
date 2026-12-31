"""The `when` of a playbook step (RSP-01). Pure code.

A small closed language, read by the parser below and never by eval. One comparison:

    ${incident.severity} == 'critical'
    ${incident.priority} != 100
    ${incident.severity} in ['high', 'critical']
    'cloud' in ${incident.surfaces}
    ${incident.labels} in ['ransomware', 'data_extortion']     (any of them)

A value that can never match, such as a severity that does not exist, is an error when the playbook
is read: a step that silently never runs is worse than a file that is refused.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from trustgrid.incidents.priority import SEVERITIES
from trustgrid.incidents.workflow import STATUSES
from trustgrid.schemas.event import Surface

MAX_LENGTH = 300
LABELS = ("data_extortion", "ransomware", "fast_exfiltration")
SURFACES = tuple(s.value for s in Surface)
Op = Literal["==", "!=", "in"]

ONE_VALUE: dict[str, tuple[str, ...] | None] = {  # field -> the values it can have; None: a number
    "severity": tuple(SEVERITIES),
    "status": STATUSES,
    "priority": None,
}
MANY_VALUES: dict[str, tuple[str, ...]] = {  # empty: any text
    "surfaces": SURFACES,
    "labels": LABELS,
    "rules": (),
    "entities": (),
}
FIELDS = (*ONE_VALUE, *MANY_VALUES)
_TOKEN = re.compile(
    r"""\s*(?:
      (?P<field>\$\{\s*incident\.(?P<name>[a-z_]+)\s*\})
    | '(?P<single>[^']*)' | "(?P<double>[^"]*)"
    | (?P<number>\d{1,9})(?![\w.])
    | (?P<op>==|!=|in\b)
    | (?P<mark>[\[\],])
    )""",
    re.VERBOSE,
)


class ConditionError(ValueError):
    """The text is not a condition. The message says why."""


@dataclass(frozen=True)
class Condition:
    text: str
    field: str
    op: Op
    values: tuple[str | int, ...]

    def holds(self, incident: Mapping[str, Any]) -> bool:
        mine = incident[self.field]
        if self.field in MANY_VALUES:  # some of them is enough
            return not {str(v).casefold() for v in mine}.isdisjoint(
                str(v).casefold() for v in self.values
            )
        return (mine in self.values) != (self.op == "!=")

    def why_not(self, incident: Mapping[str, Any]) -> str:
        mine = incident[self.field]
        shown = (", ".join(str(v) for v in mine) or "nothing") if isinstance(mine, list) else mine
        return f"The condition {self.text} does not hold: it is {shown}"[:500]


@dataclass(frozen=True)
class _Token:
    kind: Literal["field", "value", "op", "mark"]
    value: Any


def _tokens(text: str) -> list[_Token]:
    found, at = [], 0
    text = text.rstrip()
    while at < len(text):
        match = _TOKEN.match(text, at)
        if match is None:
            raise ConditionError(f"not understood from here on: {text[at : at + 30].strip()}")
        at = match.end()
        if match["field"]:
            found.append(_Token("field", match["name"]))
        elif match["op"]:
            found.append(_Token("op", match["op"]))
        elif match["mark"]:
            found.append(_Token("mark", match["mark"]))
        elif match["number"]:
            found.append(_Token("value", int(match["number"])))
        else:
            quoted = match["single"] if match["single"] is not None else match["double"]
            found.append(_Token("value", quoted))
    return found


def _list(tokens: list[_Token]) -> tuple[str | int, ...]:
    """The values between [ and ], with a comma between each two."""
    inner = tokens[1:-1]
    marks_right = (
        len(tokens) >= 3
        and tokens[0] == _Token("mark", "[")
        and tokens[-1] == _Token("mark", "]")
        and len(inner) % 2 == 1
        and all(t.kind == "value" for t in inner[::2])
        and all(t == _Token("mark", ",") for t in inner[1::2])
    )
    if not marks_right:
        raise ConditionError("`in` needs a list of values, such as ['high', 'critical']")
    return tuple(t.value for t in inner[::2])


def parse(text: str) -> Condition:
    if len(text) > MAX_LENGTH:
        raise ConditionError(f"a condition is at most {MAX_LENGTH} characters")
    tokens = _tokens(text)
    if len(tokens) < 3 or tokens[1].kind != "op":
        raise ConditionError("write one comparison: a field of the incident, then ==, != or in")
    left, op, rest = tokens[0], tokens[1].value, tokens[2:]
    values: tuple[str | int, ...]
    if left.kind == "value" and op == "in" and len(rest) == 1 and rest[0].kind == "field":
        field, values = rest[0].value, (left.value,)
        if field in ONE_VALUE:
            raise ConditionError(f"{field} is one value: compare it with ==")
    elif left.kind == "field":
        field = left.value
        if op == "in":
            values = _list(rest)
        elif len(rest) == 1 and rest[0].kind == "value":
            values = (rest[0].value,)
            if field in MANY_VALUES:
                raise ConditionError(f"{field} is a list: write 'value' in ${{incident.{field}}}")
        else:
            raise ConditionError(f"{op} needs one value in quotes, or a number")
    else:
        raise ConditionError("one side must be a field, such as ${incident.severity}")
    _check(field, values)
    return Condition(text.strip(), field, op, values)


def _check(field: str, values: tuple[str | int, ...]) -> None:
    if field not in FIELDS:
        raise ConditionError(f"no field {field}: use one of {', '.join(FIELDS)}")
    if field in ONE_VALUE and ONE_VALUE[field] is None:
        if not all(isinstance(v, int) for v in values):
            raise ConditionError(f"{field} is compared with a number")
        return
    known = ONE_VALUE.get(field) or MANY_VALUES.get(field) or ()
    for value in values:
        if not isinstance(value, str) or not value:
            raise ConditionError(f"{field} is compared with text in quotes")
        if known and value not in known:
            raise ConditionError(f"{field} is never {value}: use one of {', '.join(known)}")
