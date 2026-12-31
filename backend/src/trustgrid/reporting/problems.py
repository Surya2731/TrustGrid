"""The 17 problems of the threat report and what the product does about each (UI-09).

The numbers are in problems.json, which scripts/export_problems.py makes from the tracker. The
product never reads docs/.
"""

from functools import cache
from pathlib import Path

from trustgrid.api.schemas_platform import ProblemCoverageBoard

SOURCE = Path(__file__).with_name("problems.json")


@cache
def problem_board() -> ProblemCoverageBoard:
    """Read once: the file is part of the program and changes only with it."""
    return ProblemCoverageBoard.model_validate_json(SOURCE.read_text(encoding="utf-8"))
