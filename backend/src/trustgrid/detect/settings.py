"""An admin's changes to a rule: on or off, and tuned numbers (TEL-05). Pure code.

The YAML file says what the rule is; this says what an admin has changed about it since. The file
is never edited by the application. An override that no longer fits the rule (the file changed
under it) is ignored and reported, and the rule runs as the file says.
"""

from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from trustgrid.detect.loader import _ADAPTER, AnyRule
from trustgrid.detect.rule import TUNABLE, tuned


@dataclass(frozen=True)
class RuleSetting:
    enabled: bool | None = None  # None: as the file says
    params: dict[str, Any] | None = None


@dataclass(frozen=True)
class EffectiveRule:
    rule: AnyRule  # with the overrides applied
    enabled: bool
    default_enabled: bool
    overridden: dict[str, Any]  # the tuned values in force
    problem: str | None  # why an override was ignored, if it was


class SettingError(ValueError):
    """The overrides are not allowed for this rule."""


def tunable_names(rule: AnyRule) -> list[str]:
    return [name for name in TUNABLE if getattr(rule, name, None) is not None]


def apply_params(rule: AnyRule, params: dict[str, Any]) -> AnyRule:
    """The rule with these numbers changed, checked by the same rules as a file. Raises
    SettingError naming what is wrong."""
    allowed = tunable_names(rule)
    unknown = sorted(set(params) - set(allowed))
    if unknown:
        names = ", ".join(allowed) or "none"
        raise SettingError(f"cannot tune {', '.join(unknown)} on this rule; allowed: {names}")
    data = {**rule.model_dump(mode="python", exclude_none=True), **params}
    try:
        return _ADAPTER.validate_python(data)
    except ValidationError as error:
        first = error.errors()[0]
        field = ".".join(str(p) for p in first["loc"][-1:])
        raise SettingError(f"{field}: {str(first['msg']).removeprefix('Value error, ')}") from None


def effective(rule: AnyRule, setting: RuleSetting | None) -> EffectiveRule:
    base_enabled = rule.enabled
    if setting is None:
        return EffectiveRule(rule, base_enabled, base_enabled, {}, None)
    enabled = base_enabled if setting.enabled is None else setting.enabled
    problem: str | None = None
    out = rule
    applied: dict[str, Any] = {}
    if setting.params:
        try:
            out = apply_params(rule, setting.params)
            applied = dict(setting.params)
        except SettingError as error:
            problem = f"the saved tuning no longer fits this rule and is ignored ({error})"
    return EffectiveRule(out, enabled, base_enabled, applied, problem)


def current_values(rule: AnyRule) -> dict[str, Any]:
    """The numbers an admin may tune, as they are now."""
    return tuned(rule)
