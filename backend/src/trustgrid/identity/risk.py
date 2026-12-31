"""IDN-11: a weighted, explainable risk score per identity and for the organization.

The score is built from the findings of the identity checks (IDN-03 to IDN-08), never from
anything else, and every point of it can be traced to one of them.

How it is worked out:

* A finding has a category (the check it came from) and a severity.
* Each category has a weight: the share of risk (in percent) that a *high* finding of that category
  is worth on its own. A weaker severity is worth a fraction of it (`SEVERITY_FACTOR`).
* Findings of one category count once, at their worst: ten old keys are not ten times the risk of
  one. The count is still shown.
* Categories combine as independent risks: score = 100 x (1 - product of (1 - share)). So the
  score can never pass 100, a new finding never lowers it, and two serious findings together
  read as worse than either alone.
* Unknown is never read as bad: no data gives no finding and so no points.

Pure code: no database, no clock, no settings.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal, get_args

Category = Literal["stale", "permissions", "roles", "credentials", "mfa", "shared", "orphaned"]
Severity = Literal["high", "medium", "low", "info"]
Level = Literal["none", "low", "medium", "high", "critical"]

CATEGORIES: tuple[str, ...] = get_args(Category)
SEVERITIES: tuple[str, ...] = get_args(Severity)
LEVELS: tuple[str, ...] = get_args(Level)

# The risk (in percent) that one high finding of the category is worth on its own.
DEFAULT_WEIGHTS: dict[str, int] = {
    "mfa": 30,
    "roles": 30,
    "credentials": 20,
    "permissions": 20,
    "stale": 15,
    "shared": 15,
    "orphaned": 40,  # a leaver's live account is the worst thing an HR roster can show
}
SEVERITY_FACTOR: dict[str, float] = {"high": 1.0, "medium": 0.6, "low": 0.3, "info": 0.1}
# Lowest score of each level, highest first.
_LEVEL_FLOORS: tuple[tuple[int, Level], ...] = (
    (70, "critical"),  # five serious findings on one account score 73
    (50, "high"),
    (25, "medium"),
    (1, "low"),
)


@dataclass(frozen=True, slots=True)
class Factor:
    """One finding as the score sees it."""

    category: str
    rule: str
    severity: Severity
    reason: str


@dataclass(frozen=True, slots=True)
class Contribution:
    """What one category added. `points` are the share of the score it explains."""

    category: str
    rule: str  # the worst finding in the category
    severity: Severity
    reason: str
    weight: int
    points: float
    findings: int  # how many findings the category had


@dataclass(frozen=True, slots=True)
class RiskScore:
    score: int  # 0 to 100
    level: Level
    contributions: list[Contribution]  # biggest first


@dataclass(frozen=True, slots=True)
class OrganizationRisk:
    identities: int
    score: int | None  # the mean; none for an empty estate
    by_level: dict[str, int]
    at_risk: int  # medium or worse
    at_risk_percent: float | None


def level_of(score: int) -> Level:
    for floor, level in _LEVEL_FLOORS:
        if score >= floor:
            return level
    return "none"


def merged_weights(overrides: Mapping[str, int] | None = None) -> dict[str, int]:
    """The default weights with the given ones on top. An unknown category is an error."""
    weights = dict(DEFAULT_WEIGHTS)
    for category, weight in (overrides or {}).items():
        if category not in DEFAULT_WEIGHTS:
            raise ValueError(f"no such weight: {category!r} (use one of {', '.join(CATEGORIES)})")
        if not 0 <= weight <= 100:
            raise ValueError(f"the weight of {category} must be between 0 and 100")
        weights[category] = weight
    return weights


def _share(weight: int, severity: str) -> float:
    return weight * SEVERITY_FACTOR[severity] / 100


def score_factors(factors: Iterable[Factor], weights: Mapping[str, int] | None = None) -> RiskScore:
    """Score one identity from its findings. The order of `factors` does not matter."""
    active = merged_weights(weights)
    worst: dict[str, Factor] = {}
    counts: Counter[str] = Counter()
    for factor in factors:
        if factor.category not in active:
            raise ValueError(f"unknown category: {factor.category!r}")
        if factor.severity not in SEVERITY_FACTOR:
            raise ValueError(f"unknown severity: {factor.severity!r}")
        counts[factor.category] += 1
        held = worst.get(factor.category)
        key = (-SEVERITY_FACTOR[factor.severity], factor.rule, factor.reason)
        if held is None or key < (-SEVERITY_FACTOR[held.severity], held.rule, held.reason):
            worst[factor.category] = factor

    shares = {
        category: _share(active[category], factor.severity)
        for category, factor in worst.items()
        if _share(active[category], factor.severity) > 0
    }
    remaining = 1.0
    for category in CATEGORIES:  # a fixed order, so the same inputs always give the same float
        if category in shares:
            remaining *= 1 - shares[category]
    total = min(max(100 * (1 - remaining), 0.0), 100.0)
    score = round(total)

    total_share = sum(shares.values())
    contributions = [
        Contribution(
            category=category,
            rule=worst[category].rule,
            severity=worst[category].severity,
            reason=worst[category].reason,
            weight=active[category],
            points=round(total * share / total_share, 1),
            findings=counts[category],
        )
        for category, share in shares.items()
    ]
    contributions.sort(key=lambda c: (-c.points, CATEGORIES.index(c.category)))
    return RiskScore(score, level_of(score), contributions)


def summarize_scores(scores: Iterable[int]) -> OrganizationRisk:
    """The organization's picture: the mean score, and how many identities are at each level."""
    values = list(scores)
    by_level = dict.fromkeys(LEVELS, 0)
    for value in values:
        by_level[level_of(value)] += 1
    at_risk = by_level["medium"] + by_level["high"] + by_level["critical"]
    if not values:
        return OrganizationRisk(0, None, by_level, 0, None)
    return OrganizationRisk(
        identities=len(values),
        score=round(sum(values) / len(values)),
        by_level=by_level,
        at_risk=at_risk,
        at_risk_percent=round(100 * at_risk / len(values), 1),
    )
