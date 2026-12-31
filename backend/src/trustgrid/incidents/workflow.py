"""Where an incident may move (RSP-06). Pure code.

The normal road is open -> investigating -> contained -> closed. Also allowed:
  open or investigating -> closed      a false positive, or nothing to contain
  contained -> investigating           it was not contained after all
  closed -> investigating              reopened; it is contained and closed again in its turn
Everything else is refused: nobody can say "contained" before looking, and a closed case is not
contained again without being reopened.
"""

from trustgrid.core.errors import ConflictError

STATUSES = ("open", "investigating", "contained", "closed")
MOVES: dict[str, tuple[str, ...]] = {
    "open": ("investigating", "closed"),
    "investigating": ("contained", "closed"),
    "contained": ("closed", "investigating"),
    "closed": ("investigating",),
}


def check_move(current: str, wanted: str) -> None:
    if wanted not in MOVES[current]:
        raise ConflictError(
            f"An incident that is {current} cannot move to {wanted}",
            details={"status": current, "allowed": list(MOVES[current])},
        )
