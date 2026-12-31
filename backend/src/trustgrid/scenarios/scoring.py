"""How well the rules did on a scenario (PLT-04). Pure code.

An alert is *true* when at least one event it counts is an attack event, and *false* when all of
them are ordinary ones. How bad or how early it is plays no part. A rule is named by its row in the
plan (`detection_id`: DR-013B is another way to see DR-013).

  true positives    true alerts, of any rule: also one the plan did not expect
  false positives   false alerts
  false negatives   expected rules without a true alert. A false one does not count for the rule
  precision         true alerts / all alerts; none when nothing fired
  recall            expected rules with a true alert / expected rules; none when none was expected

Precision counts alerts because each one costs somebody time. Recall counts rules because the plan
says which of them must see the attack; ten alerts of one rule do not make up for another's
silence.

On a benign week only high and critical alerts are false positives: the plan asks for "no
high-severity alerts". Lower ones are counted apart, as accepted, and the baseline limits them.
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass

HIGH = frozenset({"high", "critical"})


@dataclass(frozen=True)
class Judged:
    """One alert: the row of the plan its rule belongs to, and whether it saw the attack."""

    detection: str
    severity: str
    true: bool


@dataclass(frozen=True)
class Score:
    expected: tuple[str, ...]
    fired: tuple[str, ...]  # rules with any alert
    missed: tuple[str, ...]
    unexpected: tuple[str, ...]  # rules with an alert that the plan does not name
    true_positives: int
    false_positives: int
    precision: float | None
    recall: float | None
    high_alerts: int = 0
    accepted: int = 0  # low and medium alerts on a benign week

    @property
    def false_negatives(self) -> int:
        return len(self.missed)

    def passed(self, *, benign: bool) -> bool:
        """An attack passes when every expected rule saw it. A benign week passes when nothing of
        high or critical severity fired."""
        return self.high_alerts == 0 if benign else not self.missed


def score(alerts: Sequence[Judged], expected: Collection[str], *, benign: bool = False) -> Score:
    wanted = tuple(sorted(set(expected)))
    fired = {a.detection for a in alerts}
    saw_it = {a.detection for a in alerts if a.true}
    true = sum(1 for a in alerts if a.true)
    high = sum(1 for a in alerts if a.severity in HIGH)
    false = high if benign else len(alerts) - true
    missed = tuple(rule for rule in wanted if rule not in saw_it)
    return Score(
        expected=wanted,
        fired=tuple(sorted(fired)),
        missed=missed,
        unexpected=tuple(sorted(fired - set(wanted))),
        true_positives=true,
        false_positives=false,
        precision=true / (true + false) if true + false else None,
        recall=(len(wanted) - len(missed)) / len(wanted) if wanted else None,
        high_alerts=high,
        accepted=len(alerts) - high if benign else 0,
    )
