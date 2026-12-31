"""RSP-07: which device to deal with first."""

import itertools
import random
from dataclasses import replace

import pytest

from trustgrid.exposure import infrastructure
from trustgrid.exposure.ranking import CONTROLS, Exposed, Ranked, explain, rank

EXPOSED = Exposed("1", "vpn-01", "vpn", internet_facing=True)
KNOWN = replace(EXPOSED, known_exploited=("CVE-2026-0001",))


def ranked(*assets: Exposed) -> list[Ranked[Exposed]]:
    return rank(assets, lambda a: a)


def score(asset: Exposed) -> int:
    return sum(r.points for r in explain(asset))


def test_rsp_07_t01_known_exploited_asset_first() -> None:
    worst = replace(KNOWN, key="9", name="zz-edge")
    others = [
        replace(EXPOSED, key="2", name="a", kind="hypervisor", owned=False, logs="none"),
        replace(KNOWN, key="3", name="b", internet_facing=False, owned=False, logs="none"),
        replace(EXPOSED, key="4", name="c", internet_facing=False),
    ]
    found = ranked(*others, worst)
    assert found[0].asset is worst
    assert (found[0].rank, found[0].score) == (1, 75)
    assert found[0].reasons[0].text == "CVE-2026-0001 is used in attacks"


@pytest.mark.parametrize("control", ["virtual_patch", "waf", *CONTROLS])
@pytest.mark.parametrize("asset", [KNOWN, EXPOSED, replace(KNOWN, internet_facing=False)])
def test_rsp_07_t02_a_compensating_control_lowers_the_rank(control: str, asset: Exposed) -> None:
    twin = replace(asset, key="0", name="a-first-by-name", controls=(control,))
    first, second = ranked(twin, asset)
    assert (first.asset, second.asset) == (asset, twin)
    assert second.score < first.score
    assert any(r.points < 0 for r in second.reasons)


@pytest.mark.parametrize("known", [(), ("CVE-2026-0001",)])
def test_rsp_07_t03_an_internal_asset_comes_later(known: tuple[str, ...]) -> None:
    outside = replace(EXPOSED, known_exploited=known)
    inside = replace(outside, key="0", name="a-first-by-name", internet_facing=False)
    first, second = ranked(inside, outside)
    assert (first.asset, second.asset) == (outside, inside)
    assert second.score < first.score


def test_rsp_07_a_virtual_patch_or_waf_does_not_hide_a_known_exploited_device() -> None:
    for control in ("virtual_patch", "waf"):
        assert score(replace(KNOWN, controls=(control,))) > score(EXPOSED)


def test_rsp_07_no_owner_and_no_logs_add_some() -> None:
    assert score(replace(KNOWN, owned=False)) > score(KNOWN)
    assert score(replace(KNOWN, logs="none")) > score(replace(KNOWN, logs="stopped")) > score(KNOWN)


def _every() -> list[Exposed]:
    """Every combination that can make a difference: 6 x 2 x 2 x 3 x 2 x 64."""
    known = [tuple(f"CVE-{i}" for i in range(n)) for n in range(6)]
    controls = [c for n in range(len(CONTROLS) + 1) for c in itertools.combinations(CONTROLS, n)]
    return [
        Exposed("x", "x", kind, facing, ids, held, owned, logs)
        for ids in known
        for facing in (True, False)
        for kind in ("vpn", "management")
        for logs in ("arriving", "stopped", "none")
        for owned in (True, False)
        for held in controls
    ]


def test_rsp_07_every_score_is_within_bounds_and_explained() -> None:
    scores = {score(a) for a in _every()}
    assert min(scores) == 0
    assert max(scores) == 97
    assert all(explain(a) for a in _every())


def _place(assets: list[Exposed], key: str) -> int:
    return next(r.rank for r in ranked(*assets) if r.asset.key == key)


def test_rsp_07_a_control_never_raises_a_rank_and_a_known_id_never_lowers_it() -> None:
    chance = random.Random(7)  # noqa: S311
    every = _every()
    for _ in range(400):
        assets = [
            replace(a, key=str(n), name=chance.choice("abc"))
            for n, a in enumerate(chance.choices(every, k=8))
        ]
        n = chance.randrange(8)
        before, mine = _place(assets, str(n)), assets[n]
        for control in (*CONTROLS, "unheard of"):
            changed = [*assets]
            changed[n] = replace(mine, controls=(*mine.controls, control))
            assert _place(changed, str(n)) >= before
            assert score(changed[n]) <= score(mine)
        changed = [*assets]
        changed[n] = replace(mine, known_exploited=(*mine.known_exploited, "CVE-new"))
        assert _place(changed, str(n)) <= before
        assert score(changed[n]) >= score(mine)


def test_rsp_07_the_order_does_not_depend_on_how_they_came_in() -> None:
    twins = [replace(EXPOSED, key=str(n), name=name) for n, name in enumerate("bAaBc")]
    expected = [r.asset.key for r in ranked(*twins)]
    assert expected == ["1", "2", "0", "3", "4"]
    for order in itertools.permutations(twins):
        assert [r.asset.key for r in ranked(*order)] == expected


def test_rsp_07_the_same_id_or_control_twice_counts_once() -> None:
    assert score(replace(EXPOSED, known_exploited=("cve-1", "CVE-1 ", ""))) == 75
    twice = replace(KNOWN, controls=("waf", "WAF", "waf"))
    assert score(twice) == score(replace(KNOWN, controls=("waf",)))


def test_rsp_07_it_knows_every_control_an_import_accepts() -> None:
    assert set(CONTROLS) == set(infrastructure.CONTROLS)


def test_rsp_07_nothing_to_rank() -> None:
    assert ranked() == []
