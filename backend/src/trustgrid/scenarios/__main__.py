"""Score the built-in rules on every scenario. Ends with 1 when a rule no longer sees what it saw,
sees it as less severe or raises more false alarms, so that a build stops there."""

import argparse
from collections.abc import Sequence
from pathlib import Path

from trustgrid.detect.store import RuleStore
from trustgrid.incidents.auto import builtin_rules
from trustgrid.scenarios.guard import BASELINE, problems, read_baseline, write_baseline
from trustgrid.scenarios.replay import Replay, Rules, replay_all
from trustgrid.scenarios.scoring import HIGH


def shipped_rules(folder: Path | None = None) -> Rules:
    """The rules as they come with the product, without anybody's tuning."""
    entries, bad = RuleStore(folder or builtin_rules()).current()
    if bad:
        raise ValueError(f"{len(bad)} rule file(s) cannot be read, first {bad[0].file}")
    return [(e.rule, e.version) for e in entries if e.rule.enabled]


def _ratio(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def _notes(result: Replay) -> str:
    """What is behind the numbers: which rules were wrong, silent, or not in the plan."""
    names: dict[str, set[str]] = {"missed": set(result.score.missed)}
    for a in result.alerts:
        if a.true:
            kind = "also seen by" if a.detection in result.score.unexpected else None
        else:
            kind = "accepted" if result.benign and a.alert.severity not in HIGH else "false"
        if kind is not None:
            names.setdefault(kind, set()).add(f"{a.alert.rule_id} ({a.alert.severity})")
    return "; ".join(f"{kind} {', '.join(sorted(found))}" for kind, found in names.items() if found)


def table(results: Sequence[Replay]) -> str:
    lines = [
        f"{'scenario':<9}{'events':>7}{'true':>6}{'false':>7}{'missed':>8}{'incidents':>11}"
        f"{'precision':>11}{'recall':>8}  notes"
    ]
    for r in results:
        s = r.score
        lines.append(
            f"{r.scenario_id:<9}{r.events:>7}{s.true_positives:>6}{s.false_positives:>7}"
            f"{s.false_negatives:>8}{len(r.incidents):>11}{_ratio(s.precision):>11}"
            f"{_ratio(s.recall):>8}  {_notes(r)}".rstrip()
        )
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None, *, rules: Rules | None = None, path: Path = BASELINE
) -> int:
    parser = argparse.ArgumentParser(prog="trustgrid.scenarios", description=__doc__)
    parser.add_argument(
        "--accept", action="store_true", help="write today's results as the new baseline"
    )
    args = parser.parse_args(argv)
    used = shipped_rules() if rules is None else rules
    results = replay_all(used)
    print(table(results))  # noqa: T201
    if args.accept:
        write_baseline(results, path)
        print(f"baseline written: {path}")  # noqa: T201
    found = problems(results, read_baseline(path), [rule.id for rule, _ in used])
    for line in found:
        print(f"FAILED {line}")  # noqa: T201
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
