"""RSP-06: the moves an incident can make. Pure logic."""

from itertools import product

import pytest

from trustgrid.core.errors import ConflictError
from trustgrid.incidents.workflow import MOVES, STATUSES, check_move

LEGAL = {
    ("open", "investigating"),
    ("open", "closed"),  # a false positive
    ("investigating", "contained"),
    ("investigating", "closed"),
    ("contained", "closed"),
    ("contained", "investigating"),  # not contained after all
    ("closed", "investigating"),  # reopened
}


@pytest.mark.parametrize(
    ("before", "after"), [p for p in product(STATUSES, repeat=2) if p[0] != p[1]]
)
def test_rsp_06_t03_only_the_listed_moves_are_possible(before: str, after: str) -> None:
    if (before, after) in LEGAL:
        check_move(before, after)
    else:
        with pytest.raises(ConflictError):
            check_move(before, after)


def test_rsp_06_t03_closed_to_contained_is_refused() -> None:
    with pytest.raises(ConflictError):
        check_move("closed", "contained")


def test_rsp_06_every_status_leads_somewhere() -> None:
    assert set(MOVES) == set(STATUSES)
    assert all(MOVES.values())
