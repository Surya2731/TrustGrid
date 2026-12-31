"""IDN-02: how well the rules agree with the generator's known answers.

The generator labels every identity. We hide the label, classify, and compare. This measures the
rules; it does not tune them to the generator (its names are a stand-in for real ones).
Shadow is left out: it depends on which sources the owner calls sanctioned, not on the account.
"""

from collections import Counter

from trustgrid.datagen import generate
from trustgrid.identity.classifier import Context, Subject, classify
from trustgrid.schemas.identity import IdentityClass


def test_idn_02_agreement_with_generated_ground_truth() -> None:
    dataset = generate(seed=42, profile="medium")
    outcome: Counter[tuple[str, str]] = Counter()
    for identity in dataset.identities:
        truth = identity.identity_class
        if truth is IdentityClass.SHADOW or truth is None:
            continue
        found = classify(
            Subject(
                source=identity.source,
                external_id=identity.external_id,
                name=identity.name,
                owner=identity.owner,
                raw_attributes=identity.raw_attributes,
            ),
            Context(),
        ).identity_class
        outcome[(truth.value, found.value if found else "unclassified")] += 1

    total = sum(outcome.values())
    wrong = sum(n for (truth, found), n in outcome.items() if found not in (truth, "unclassified"))
    right = sum(n for (truth, found), n in outcome.items() if truth == found)
    assert total >= 100
    assert wrong == 0, dict(outcome)  # never a confident wrong answer
    assert right / total >= 0.9, dict(outcome)
    for kind in ("human", "machine", "ai_agent"):
        hit = outcome[(kind, kind)]
        seen = sum(n for (truth, _), n in outcome.items() if truth == kind)
        assert seen == 0 or hit / seen >= 0.6, (kind, dict(outcome))
