"""What a detection rule is (TEL-05). Pure code: no database, no files.

A rule is a small YAML document. It says which events count (`match`), how many or in what order
(`type`), over how long (`window`), and what the alert says. Four kinds:

  threshold  N events (or N different values of a field) for one entity inside a window.
             "10 failed logins for one account in 5 minutes." With `sum` a number in the events
             is added up instead: "records read, 100,000 in an hour."
  sequence   step A, then step B, for one entity inside a window, in that order.
             "A password reset, then a sign-in by that account within 30 minutes." A step can ask
             for a value that is `new` for the entity, or for the `sum` of a number.
  baseline   an entity's count in a time bucket far above its own recent history.
             "Reads in one hour far above this identity's usual hour."
  first_seen a value of a field that the entity has not shown in the history period.
             "A sign-in to this hypervisor from an address never used for it."

`match` is a set of conditions that must all hold, or a list of such sets of which one must.

A rule with a typo in it is refused, never half-loaded: unknown keys are errors, so a misspelt
`treshold` cannot silently turn into a rule that never fires.
"""

import re
from datetime import time, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo

from pydantic import AfterValidator, BeforeValidator, Field, field_validator, model_validator

from trustgrid.detect.lists import LIST_NAMES
from trustgrid.schemas.common import FrozenModel
from trustgrid.schemas.event import SourceType

RULE_ID = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$"
MIN_WINDOW = timedelta(seconds=1)
MAX_WINDOW = timedelta(days=30)
_DURATION = re.compile(r"^(\d{1,6})([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}

# The event fields a rule may look at, and the name each has in a rule.
FIELDS = frozenset(
    {
        "action",
        "outcome",
        "source_type",
        "source_id",
        "surface",
        "actor.id",
        "actor.name",
        "actor.type",
        "target.type",
        "target.id",
        "src_ip",
        "device_id",  # to count or to find a new one, attributes.registered_device counts as well
        "session_id",
        "geo.country",
        "geo.city",
        # Worked out from the event (see detect/names.py):
        "account",  # the actor's login without its domain: CORP\ann and ann@corp.example are ann
        "target.account",  # the same for the target, where that is an account
        "remote_tool",  # the remote-access tool the program or product is
        "odd_ending",  # a file's ending, when honest programs do not write such a one
        "odd_ending_by",  # the host, the program and that ending, to group on; made-up endings
        "word_ending_by",  # the same for the other endings, which can be a word of an honest job
        "document_kind",  # what the file was before it got that ending: docx, pdf, ...
        "device_or_source",  # the device, or the log source where the event names none
        "account.realm",  # whose account it is, a domain; in `same`, corp is corp.example
        "role_is_admin",  # `true` or `false`, by the words of attributes.role
        "url_path",  # the target's address without `?` and what follows
        "scopes",  # what an app was given access to, also the last part of a scope's address
        # What a command line does, however it is written (see detect/commands.py):
        "command",  # its text without quotes and repeated blanks, and programs without their path
        "makes_archive",  # the program that packs files
        "stops_protection",  # the security service or setting it switches off
        "runs_unseen",  # `encoded` or `download`: it hides what it does, or runs what it fetches
        "outside_hosts",  # the hosts it names; with not_in_list, one that is not listed is enough
        "drive_top",  # the file it runs, when that is at the top of a drive other than A: to C:
        "runs_file",  # the program or script that is run, in lower case
    }
)
TIME = "time"  # the event's own time: only for the condition `outside_hours`
_ATTRIBUTE = re.compile(r"^attributes\.[a-z][a-z0-9_]{0,63}$")
TUNABLE = (
    "threshold", "window", "sigma", "min_count", "history", "bucket", "above_peak",
    "hours", "days", "time_zone",
)  # fmt: skip
MAX_SUM = 10**15  # a sum of bytes gets this large; a count of events never does
MAX_COUNT = 1_000_000

Tactic = Literal[
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery",
    "lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
]  # fmt: skip
_TECHNIQUE = re.compile(r"\bT\d{4}(\.\d{3})?\b")


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


def parse_duration(value: str) -> timedelta:
    """`30s`, `5m`, `2h` or `1d`, between one second and thirty days."""
    found = _DURATION.match(value.strip()) if isinstance(value, str) else None
    if not found:
        raise ValueError("a duration looks like 30s, 5m, 2h or 1d")
    span = timedelta(seconds=int(found[1]) * _UNIT[found[2]])
    if not MIN_WINDOW <= span <= MAX_WINDOW:
        raise ValueError("a duration must be between 1s and 30d")
    return span


def format_duration(span: timedelta) -> str:
    seconds = int(span.total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def check_field(name: str) -> str:
    if name in FIELDS or _ATTRIBUTE.match(name):
        return name
    raise ValueError(
        "not a field a rule can use: " + ", ".join(sorted(FIELDS)) + ", or attributes.<name>"
    )


def _number_field(name: str | None) -> str | None:
    if name is not None and not _ATTRIBUTE.match(name):
        raise ValueError("only an attribute can be added up: attributes.<name>")
    return name


DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_HOURS = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")


def parse_hours(value: str) -> tuple[time, time]:
    """`07:00-19:00`; `22:00-06:00` goes past midnight."""
    found = _HOURS.match(value.strip())
    if not found:
        raise ValueError("hours look like 07:00-19:00")
    start, end = time(int(found[1]), int(found[2])), time(int(found[3]), int(found[4]))
    if start == end:
        raise ValueError("the hours start and end at the same time")
    return start, end


def parse_days(value: str) -> frozenset[int]:
    """`mon-fri`, or some of them: `mon,wed,sat`. Monday is 0."""
    found: set[int] = set()
    for part in value.strip().lower().split(","):
        first, _, last = part.strip().partition("-")
        if first not in DAYS or (last or first) not in DAYS:
            raise ValueError("days look like mon-fri or mon,wed,sat")
        a, b = DAYS.index(first), DAYS.index(last or first)
        found.update(range(a, b + 1) if a <= b else [*range(a, 7), *range(b + 1)])
    return frozenset(found)


def check_zone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ValueError, OSError, LookupError):  # not found, not a zone file, or an odd path
        raise ValueError("not a time zone: use a name such as Europe/Paris or UTC") from None
    return value


def _texts(value: Any) -> Any:
    return (value,) if isinstance(value, str) else value


def _sets(value: Any) -> Any:
    if isinstance(value, str) or (
        isinstance(value, list | tuple) and all(isinstance(v, str) for v in value)
    ):
        return (_texts(value),)
    return value


Scalar = str | int | bool
Texts = Annotated[tuple[Annotated[str, Field(min_length=1)], ...], BeforeValidator(_texts)]
_LISTS = (
    "any_of", "none_of", "prefix", "suffix", "contains", "contains_all", "any_word", "file_name",
)  # fmt: skip


class Condition(FrozenModel):
    """One test on one field. A bare value means equals, a list means any of. Everything said in
    one condition must hold. A field the event does not have meets no condition, also not a
    negative one, unless `or_missing` says that it does."""

    equals: Scalar | None = None
    any_of: tuple[Scalar, ...] | None = Field(default=None, alias="in")
    none_of: tuple[Scalar, ...] | None = Field(default=None, alias="not_in")
    not_equal: Scalar | None = Field(default=None, alias="not")
    # Text, or a list of which one must fit:
    prefix: Texts | None = None
    suffix: Texts | None = None
    contains: Texts | None = None
    contains_all: Annotated[tuple[Texts, ...], BeforeValidator(_sets)] | None = Field(
        default=None,
        description="Every one of these, in any order; or a list of such lists, of which one must",
    )
    any_word: Texts | None = Field(
        default=None, description="One of these is a whole word of text split at blanks and commas"
    )
    file_name: Texts | None = Field(
        default=None, description="The last part of a path, whatever its case"
    )
    ignore_case: bool = False
    at_least: float | None = Field(default=None, allow_inf_nan=False)
    in_list: str | None = Field(default=None, description="On this reference list")
    not_in_list: str | None = None
    address: Literal["external", "internal"] | None = None
    exists: bool | None = None
    or_missing: bool = Field(default=False, description="Also holds when the event has no value")
    # Only on `time`:
    outside_hours: str | None = None
    days: str = "mon-fri"
    time_zone: str = "UTC"

    # Blanks matter here: " -enc" is not "-enc".
    model_config = FrozenModel.model_config | {
        "populate_by_name": True,
        "str_strip_whitespace": False,
    }

    @field_validator("in_list", "not_in_list")
    @classmethod
    def _known_list(cls, value: str | None) -> str | None:
        if value is not None and value not in LIST_NAMES:
            raise ValueError("not a reference list: " + ", ".join(sorted(LIST_NAMES)))
        return value

    @field_validator("outside_hours")
    @classmethod
    def _good_hours(cls, value: str | None) -> str | None:
        if value is not None:
            parse_hours(value)
        return value

    @field_validator("days")
    @classmethod
    def _good_days(cls, value: str) -> str:
        parse_days(value)
        return value

    @field_validator("time_zone")
    @classmethod
    def _good_zone(cls, value: str) -> str:
        return check_zone(value)

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, data: Any) -> Any:
        if isinstance(data, list):
            return {"in": data}
        if isinstance(data, str | int | bool):
            return {"equals": data}
        return data

    @model_validator(mode="after")
    def _says_something(self) -> "Condition":
        used = [
            n
            for n in (
                "equals", "not_equal", *_LISTS, "at_least", "in_list", "not_in_list", "address",
                "exists", "outside_hours",
            )
            if getattr(self, n) is not None
        ]  # fmt: skip
        if not used:
            raise ValueError(
                "a condition needs a value, a list, or one of: "
                "in, not_in, not, prefix, suffix, contains, contains_all, any_word, file_name, "
                "at_least, "
                "in_list, not_in_list, address, exists"
            )
        if self.exists is not None and self.or_missing:
            raise ValueError("exists and or_missing contradict each other")
        for lst in (getattr(self, name) for name in _LISTS):
            if lst is not None and not 1 <= len(lst) <= 50:
                raise ValueError("a list has between 1 and 50 values")
        # Every text contains the empty one: such a condition would match every event.
        words = [getattr(self, n) or () for n in ("suffix", "contains", "any_word", "file_name")]
        sets = self.contains_all or ()
        if not all(sets) or any("" in some for some in (*words, *sets)):
            raise ValueError("an empty text is part of every value: write what to look for")
        return self


def _condition_field(name: str) -> str:
    return name if name == TIME else check_field(name)


FieldName = Annotated[str, AfterValidator(_condition_field)]  # a bad name is reported at its key
Conditions = dict[FieldName, Condition]


def _alternatives(value: Any) -> Any:
    return [value] if isinstance(value, dict) else value


def _check_match(match: tuple[Conditions, ...]) -> tuple[Conditions, ...]:
    if not 1 <= len(match) <= 12:
        raise ValueError("match is one set of conditions or a list of 1 to 12 of them")
    for conditions in match:
        if not conditions:
            raise ValueError("match needs at least one field")
        if len(conditions) > 12:
            raise ValueError("match has at most 12 fields")
        for name, condition in conditions.items():
            if (name == TIME) != (condition.outside_hours is not None):
                raise ValueError("`time` takes outside_hours, and no other field does")
    return match


# One set of conditions, or several of which one must hold.
Match = Annotated[
    tuple[Conditions, ...], BeforeValidator(_alternatives), AfterValidator(_check_match)
]


class _Common(FrozenModel):
    id: str = Field(pattern=RULE_ID)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    technique: str = Field(
        default="", max_length=120, description="MITRE ATT&CK: the id and the name"
    )
    tactic: Tactic | None = Field(default=None, description="What the attacker is after with it")
    sources: tuple[SourceType, ...] = Field(default=(), description="Kinds of log it reads")
    detection_id: str = Field(
        default="", max_length=20, description="Row in the Detection Rules sheet"
    )
    severity: Severity
    enabled: bool = True
    tags: tuple[str, ...] = ()

    @field_validator("technique")
    @classmethod
    def _technique(cls, value: str) -> str:
        if value and not _TECHNIQUE.search(value):
            raise ValueError("name the technique by its id, such as T1078")
        return value


class _Windowed(_Common):
    window: str = Field(description="How long, e.g. 5m")

    @field_validator("window")
    @classmethod
    def _window(cls, value: str) -> str:
        parse_duration(value)
        return value.strip()

    @property
    def window_span(self) -> timedelta:
        return parse_duration(self.window)


Onset = Annotated[
    Literal["first", "fired"],
    Field(
        description="When what is wrong began, for the time to exfiltration. first: with the first "
        "event. fired: with the one that fired it, for a rule whose first event is ordinary"
    ),
]


class ThresholdRule(_Windowed):
    type: Literal["threshold"]
    onset: Onset = "first"
    match: Match
    group_by: str | None = Field(default=None, description="One alert per value of this field")
    threshold: int = Field(ge=1, le=MAX_SUM)
    distinct: str | None = Field(
        default=None, description="Count different values of this field instead of events"
    )
    distinct_any: tuple[str, ...] | None = Field(
        default=None,
        min_length=2,
        max_length=4,
        description="The same for several fields, each on its own: the one with the most counts. "
        "An event that does not have a value adds nothing to that field",
    )
    also_distinct: str | None = Field(
        default=None,
        description="There must also be `also_threshold` different values of this field",
    )
    also_threshold: int | None = Field(default=None, ge=2, le=MAX_COUNT)
    sum: str | None = Field(
        default=None, description="Add up this attribute instead of counting events"
    )
    # Working hours for the condition `time: outside_hours`, here so that they can be tuned.
    hours: str | None = None
    days: str | None = None
    time_zone: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _working_hours(cls, data: Any) -> Any:
        if not isinstance(data, dict) or data.get("hours") is None:
            return data
        said = {"outside_hours": data["hours"]}
        said |= {n: data[n] for n in ("days", "time_zone") if data.get(n) is not None}
        sets = _alternatives(data.get("match"))
        if not isinstance(sets, list | tuple):
            return data
        filled = [{**s, TIME: said} if isinstance(s, dict) and TIME in s else s for s in sets]
        return {**data, "match": filled}

    @field_validator("sum")
    @classmethod
    def _s(cls, value: str | None) -> str | None:
        return _number_field(value)

    @model_validator(mode="after")
    def _measure(self) -> "ThresholdRule":
        if sum(m is not None for m in (self.sum, self.distinct, self.distinct_any)) > 1:
            raise ValueError("a rule counts events, different values or a sum: not two of them")
        if (self.also_distinct is None) != (self.also_threshold is None):
            raise ValueError("also_distinct and also_threshold need each other")
        if self.sum is None and self.threshold > MAX_COUNT:
            raise ValueError(f"threshold is at most {MAX_COUNT} events")
        if self.hours is None and (self.days is not None or self.time_zone is not None):
            raise ValueError("days and time_zone need hours")
        if self.hours is not None and not any(TIME in s for s in self.match):
            raise ValueError("hours are only used by the condition `time: outside_hours`")
        return self

    @field_validator("group_by", "distinct", "also_distinct")
    @classmethod
    def _f(cls, value: str | None) -> str | None:
        return None if value is None else check_field(value)

    @field_validator("distinct_any")
    @classmethod
    def _any(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        return None if value is None else tuple(check_field(name) for name in value)


class Step(FrozenModel):
    name: str = Field(default="", max_length=60)
    match: Match
    key: str | None = Field(default=None, description="Field that ties this step to the others")
    count: int = Field(default=1, ge=1, le=1000, description="Events this step needs")
    same: tuple[str, ...] = Field(default=(), description="Fields equal to the first step's")
    different: tuple[str, ...] = Field(
        default=(), description="Fields that differ from the first step's"
    )
    new: tuple[str, ...] = Field(
        default=(), description="At least one of these has a value not seen in the rule's history"
    )
    sum: str | None = Field(
        default=None, description="Add up this attribute until it reaches the rule's threshold"
    )

    @field_validator("sum")
    @classmethod
    def _n(cls, value: str | None) -> str | None:
        return _number_field(value)

    @field_validator("key")
    @classmethod
    def _k(cls, value: str | None) -> str | None:
        return None if value is None else check_field(value)

    @field_validator("same", "different", "new")
    @classmethod
    def _s(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for name in value:
            check_field(name)
        return value


class _Remembers(_Windowed):
    """What it takes to call a value new."""

    history: str | None = Field(default=None, description="How far back a value counts as known")
    min_history: str = Field(
        default="3d", description="Nothing is new for an entity watched for less than this"
    )
    min_events: int = Field(
        default=3, ge=1, le=10_000, description="...or with fewer earlier events than this"
    )

    @field_validator("history", "min_history")
    @classmethod
    def _h(cls, value: str | None) -> str | None:
        if value is not None:
            parse_duration(value)
        return value

    @model_validator(mode="after")
    def _enough(self) -> "_Remembers":
        if self.history is not None and self.history_span < self.min_history_span:
            raise ValueError("min_history cannot be more than history")
        return self

    @property
    def history_span(self) -> timedelta:
        return timedelta(0) if self.history is None else parse_duration(self.history)

    @property
    def min_history_span(self) -> timedelta:
        return parse_duration(self.min_history)


class SequenceRule(_Remembers):
    type: Literal["sequence"]
    onset: Onset = "first"
    group_by: str = Field(description="Field that ties the steps to one entity")
    steps: tuple[Step, ...] = Field(min_length=2, max_length=6)
    threshold: int | None = Field(
        default=None, ge=1, le=MAX_SUM, description="What the step with a `sum` has to reach"
    )

    @model_validator(mode="after")
    def _steps_fit(self) -> "SequenceRule":
        if any(s.new for s in self.steps) != (self.history is not None):
            raise ValueError("history goes with a step that has `new`, and only with one")
        if any(s.sum for s in self.steps) != (self.threshold is not None):
            raise ValueError("threshold goes with a step that has a `sum`, and only with one")
        return self

    @field_validator("group_by")
    @classmethod
    def _g(cls, value: str) -> str:
        return check_field(value)


class BaselineRule(_Common):
    type: Literal["baseline"]
    match: Match
    group_by: str
    bucket: str = Field(description="Size of one time bucket, e.g. 1h")
    history: int = Field(ge=6, le=720, description="How many earlier buckets make the baseline")
    min_history: int | None = Field(
        default=None, ge=1, le=720, description="Earlier buckets with activity needed to judge"
    )
    sigma: float = Field(ge=1, le=20, description="How many standard deviations above normal")
    min_count: int = Field(ge=1, le=MAX_SUM, description="Never alert below this many events")
    sum: str | None = Field(
        default=None, description="Add up this attribute instead of counting events"
    )
    above_peak: float | None = Field(
        default=None, ge=1, le=1000,
        description="Also at least this many times its busiest earlier bucket: a job that peaks "
        "every night is not a spike",
    )  # fmt: skip

    @field_validator("sum")
    @classmethod
    def _s(cls, value: str | None) -> str | None:
        return _number_field(value)

    @field_validator("group_by")
    @classmethod
    def _g(cls, value: str) -> str:
        return check_field(value)

    @field_validator("bucket")
    @classmethod
    def _b(cls, value: str) -> str:
        parse_duration(value)
        return value.strip()

    @model_validator(mode="after")
    def _history(self) -> "BaselineRule":
        if self.min_history is not None and self.min_history > self.history:
            raise ValueError("min_history cannot be more than history")
        return self

    @property
    def bucket_span(self) -> timedelta:
        return parse_duration(self.bucket)

    @property
    def needed_history(self) -> int:
        return self.min_history if self.min_history is not None else max(1, self.history // 2)

    @property
    def lookback(self) -> timedelta:
        # One more than it counts: the busiest bucket may begin in the one before (see _baseline).
        return self.bucket_span * (self.history + 2)


class FirstSeenRule(_Remembers):
    type: Literal["first_seen"]
    match: Match
    group_by: str = Field(description="Whose history a value is compared with")
    fields: tuple[str, ...] = Field(
        min_length=1, max_length=4, description="A new value of any of these fires the rule"
    )
    history: str = Field(description="How far back a value counts as known")
    unless: Match | None = Field(
        default=None,
        description="Events that never fire but are remembered: what was approved is known later",
    )
    judged_on: Literal["matches", "entity", "source"] = Field(
        default="matches",
        description="What must have been seen for `min_history` before anything is new. matches: "
        "events this rule matches, for this entity. entity: any event of the entity, for one that "
        "normally never does this. source: any event of the log source",
    )

    @field_validator("group_by")
    @classmethod
    def _g(cls, value: str) -> str:
        return check_field(value)

    @field_validator("fields")
    @classmethod
    def _f(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(check_field(name) for name in value)


AnyRule = ThresholdRule | SequenceRule | BaselineRule | FirstSeenRule
Rule = Annotated[AnyRule, Field(discriminator="type")]


def lookback_of(rule: AnyRule) -> timedelta:
    """How far before the period asked for the engine needs events to judge the first moment."""
    if isinstance(rule, BaselineRule):
        return rule.lookback
    if isinstance(rule, SequenceRule | FirstSeenRule):
        return rule.window_span + rule.history_span
    return rule.window_span


def matches_of(rule: AnyRule) -> tuple[Conditions, ...]:
    """Every set of conditions an event can meet to count."""
    if isinstance(rule, SequenceRule):
        return tuple(conditions for step in rule.steps for conditions in step.match)
    return rule.match


def _every_condition(rule: AnyRule) -> tuple[Conditions, ...]:
    unless = rule.unless if isinstance(rule, FirstSeenRule) else None
    return matches_of(rule) + (unless or ())


def lists_of(rule: AnyRule) -> frozenset[str]:
    """The reference lists the rule compares with."""
    return frozenset(
        name
        for conditions in _every_condition(rule)
        for condition in conditions.values()
        for name in (condition.in_list, condition.not_in_list)
        if name is not None
    )


def tuned(rule: AnyRule) -> dict[str, Any]:
    """The values an admin may tune on this rule, as they are now."""
    values = {name: getattr(rule, name, None) for name in TUNABLE}
    return {name: value for name, value in values.items() if value is not None}
