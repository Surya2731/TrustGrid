"""The regression guard (PLT-04-T04): every scenario against the committed baseline.

`baseline.json` holds, for each scenario as it was last accepted:

* `recall`, of which a scenario may lose the margin and no more. The margin is small enough that
  losing one expected row of the plan always counts: the longest list has nine, so one is 0.11.
* `rules`: every rule that saw the attack, with its severity. Several rules can stand for one row
  of the plan, so one of them can fall silent, or drop to "low" where no incident opens, while the
  recall stays the same.
* `false_alarms` that are known, by rule, and `accepted_alerts`: how many low and medium ones the
  normal week raises, and in `week` of which rule and severity they are. More of them means that a
  rule became noisy; the total alone would let one rule hide behind another that fell silent.

A rule that sees the attack in no scenario is guarded by nothing here. Those are listed below.

To accept a new state, a person runs `python -m trustgrid.scenarios --accept` and commits the
file, where the change can be reviewed.
"""

import json
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from trustgrid.incidents.priority import RANK
from trustgrid.scenarios.replay import Replay

BASELINE = Path(__file__).with_name("baseline.json")
MARGIN = 0.05
# Why no scenario shows them, and what guards each instead. The demo data has all of them
# (demo_stories.py), so that they can be seen at work.
WITHOUT_SCENARIO = {
    "DR-010B": "No vendor log that we read says at the creation of an account that it is an "
    "administrator: only a source that writes our own format can. "
    "Guarded by tests/unit/test_tel_05_identity_rules.py.",
    "DR-015B": "In the scenarios the backups are deleted by commands that say so: DR-015 sees it. "
    "Guarded by test_tel_05_dr_015b_a_planned_backup_script_is_quiet.",
    "DR-022B": "The fake installer of SC-04 is a program, which DR-022 sees, and not a disk image. "
    "Guarded by test_tel_11_t02_a_program_on_a_disk_image_that_was_opened.",
    "DR-031B": "The files of SC-04 get an ending that DR-031 sees, and a gang uses one. "
    "Guarded by test_tel_10_a_word_after_many_kinds_of_files_is_encryption.",
    "DR-031C": "The same as for DR-031B. "
    "Guarded by test_tel_10_very_many_files_of_a_few_kinds_are_encryption.",
}


@dataclass(frozen=True)
class Baseline:
    recall: Mapping[str, float]
    margin: float = MARGIN
    accepted: Mapping[str, int] = field(default_factory=dict)
    rules: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    false_alarms: Mapping[str, Mapping[str, int]] = field(default_factory=dict)
    week: Mapping[str, Mapping[str, Mapping[str, int]]] = field(default_factory=dict)


def _seen_by(result: Replay) -> dict[str, str]:
    """The rules that saw the attack, each with the highest severity it gave."""
    found: dict[str, str] = {}
    for a in result.alerts:
        rule, severity = a.alert.rule_id, a.alert.severity
        if a.true and RANK[severity] >= RANK[found.get(rule, severity)]:
            found[rule] = severity
    return dict(sorted(found.items()))


def _false_alarms(result: Replay) -> dict[str, int]:
    return dict(sorted(Counter(a.alert.rule_id for a in result.alerts if not a.true).items()))


def _in_the_week(result: Replay) -> dict[str, dict[str, int]]:
    """How many low and medium alerts each rule raised. A worse one is never accepted."""
    found: dict[str, dict[str, int]] = {}
    for rule, severity in sorted((a.alert.rule_id, a.alert.severity) for a in result.alerts):
        if RANK[severity] < RANK["high"]:
            of_rule = found.setdefault(rule, {})
            of_rule[severity] = of_rule.get(severity, 0) + 1
    return found


def read_baseline(path: Path = BASELINE) -> Baseline:
    data = json.loads(path.read_text())
    return Baseline(
        {k: float(v) for k, v in data["recall"].items()},
        float(data["margin"]),
        {k: int(v) for k, v in data["accepted_alerts"].items()},
        data["rules"],
        data["false_alarms"],
        data.get("week", {}),
    )


def write_baseline(results: Sequence[Replay], path: Path = BASELINE) -> None:
    attacks = [r for r in results if not r.benign]
    data = {
        "margin": MARGIN,
        "recall": {
            r.scenario_id: round(r.score.recall, 4) for r in attacks if r.score.recall is not None
        },
        "rules": {r.scenario_id: _seen_by(r) for r in attacks},
        "false_alarms": {r.scenario_id: found for r in attacks if (found := _false_alarms(r))},
        "accepted_alerts": {r.scenario_id: r.score.accepted for r in results if r.benign},
        "week": {r.scenario_id: week for r in results if r.benign and (week := _in_the_week(r))},
    }
    path.write_text(json.dumps(data, indent=2) + "\n")


def problems(
    results: Iterable[Replay], baseline: Baseline, rules: Collection[str] | None = None
) -> list[str]:
    """Why the build must fail; nothing when it may go on. With the ids of the rules that were
    used, also which of them no scenario guards."""
    found: list[str] = []
    seen: dict[str, dict[str, str]] = {}  # scenario, rule, severity
    for result in results:
        seen[result.scenario_id] = _seen_by(result)
        found += _on_a_normal_week(result, baseline) if result.benign else _lost(result, baseline)
    found += [
        f"{name}: in the baseline but not replayed"
        for name in sorted(baseline.recall.keys() - seen.keys())
    ]
    return found if rules is None else found + _unguarded(seen, baseline, rules)


def _on_a_normal_week(result: Replay, baseline: Baseline) -> list[str]:
    name, score, found = result.scenario_id, result.score, []
    if score.high_alerts:
        found.append(f"{name}: {score.high_alerts} high or critical alert(s) on ordinary activity")
    allowed = baseline.accepted.get(name, 0)
    if score.accepted > allowed:
        found.append(
            f"{name}: {score.accepted} low or medium alert(s) on ordinary activity, "
            f"{allowed} accepted"
        )
    # A baseline made by hand without this part says nothing about the rules.
    known = baseline.week.get(name)
    for rule, by_severity in _in_the_week(result).items() if known is not None else ():
        for severity, count in by_severity.items():
            before = (known or {}).get(rule, {}).get(severity, 0)
            if count > before:
                found.append(
                    f"{name}: {rule} raises {count} {severity} alert(s) on ordinary activity, "
                    f"{before} accepted"
                )
    return found


def _lost(result: Replay, baseline: Baseline) -> list[str]:
    name, score, found = result.scenario_id, result.score, []
    before, now = baseline.recall.get(name), score.recall
    if before is None:
        return [f"{name}: not in the baseline, so nothing guards it"]
    if now is None or now < before - baseline.margin:
        found.append(
            f"{name}: recall fell from {before:.2f} to {now or 0:.2f}, "
            f"missing {', '.join(score.missed) or 'every expected rule'}"
        )
    seen = _seen_by(result)
    for rule, severity in baseline.rules.get(name, {}).items():
        if rule not in seen:
            found.append(f"{name}: {rule} no longer sees the attack")
        elif RANK[seen[rule]] < RANK[severity]:
            found.append(f"{name}: {rule} is only {seen[rule]}, was {severity}")
    known = baseline.false_alarms.get(name, {})
    # A baseline made by hand without the part on rules says nothing about them.
    for rule, count in _false_alarms(result).items() if name in baseline.rules else ():
        if count > known.get(rule, 0):
            found.append(
                f"{name}: {rule} raises {count} false alarm(s), {known.get(rule, 0)} accepted"
            )
    return found


def _unguarded(
    seen: Mapping[str, Mapping[str, str]], baseline: Baseline, rules: Collection[str]
) -> list[str]:
    guarded = {rule for by_rule in baseline.rules.values() for rule in by_rule}
    found = [
        f"{rule}: sees the attack in no accepted scenario, so nothing guards it"
        for rule in sorted(set(rules) - guarded - WITHOUT_SCENARIO.keys())
    ]
    for rule in WITHOUT_SCENARIO:
        listed = f"{rule}: on the list of rules without a scenario, but"
        if rule not in rules:
            found.append(f"{listed} it is gone")
        found += [f"{listed} {name} has it" for name, by_rule in seen.items() if rule in by_rule]
    return found
