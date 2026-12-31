"""UI-09: the numbers of the problem coverage board, and the script that makes them."""

import importlib.util
import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from trustgrid.api.schemas_platform import ProblemCoverageBoard
from trustgrid.reporting.problems import problem_board

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "export_problems.py"
AT = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(scope="module")
def script() -> Any:
    spec = importlib.util.spec_from_file_location("export_problems", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sheets(features: list[tuple[str, str, str]], tests: list[tuple[str, str]]) -> dict[str, Any]:
    head = ("Problem", "Problem statement", "Main pillar", "Evidence in the Unit 42 report")
    return {
        "Features": [
            ("Feature ID", "Feature", "Sprint", "Problems addressed", "Status"),
            *((i, f"Feature {i}", "S1", problems, status) for i, problems, status in features),
        ],
        "Test Cases": [("Feature ID", "Status"), *tests, (None, None)],
        "Problem Mapping": [
            head, *((f"P{n}", f"Problem {n}", "Identity", "x") for n in range(1, 18)),
            ("A footnote", None, None, None),
        ],
    }  # fmt: skip


def test_ui_09_t01_seventeen_problems_with_feature_and_test_counts() -> None:
    board = problem_board()
    assert [p.id for p in board.items] == [f"P{n}" for n in range(1, 18)]
    for p in board.items:
        assert p.statement
        assert p.evidence
        assert p.feature_count == len(p.features) > 0
        assert p.features_done == sum(f.status == "done" for f in p.features)
        assert p.tests == sum(f.tests for f in p.features) > 0
        assert p.tests_green == sum(f.tests_green for f in p.features) <= p.tests
        finished = all(f.status == "done" and 0 < f.tests == f.tests_green for f in p.features)
        assert (p.status == "done") == finished
    assert "our own tests pass" in board.note


def test_the_script_counts_features_tests_and_green_ones(script: Any) -> None:
    made = script.board(
        sheets(
            [("A-1", "P1, P2", "Done"), ("A-2", "P2", "In Progress"), ("A-3", "P3", "Done"),
             ("A-4", "P4", "Not Started"), ("A-5", "P5", "Done")],
            [("A-1", "Green"), ("A-1", "Refactored"), ("A-2", "Green"), ("A-2", "Red"),
             ("A-3", "Red"), ("A-4", "Not Written")],
        ),
        AT,
    )  # fmt: skip
    board = ProblemCoverageBoard.model_validate(made)
    seen = {
        p.id: (p.status, p.feature_count, p.features_done, p.tests, p.tests_green)
        for p in board.items[:6]
    }
    assert seen == {
        "P1": ("done", 1, 1, 2, 2),
        "P2": ("in_progress", 2, 1, 4, 3),
        "P3": ("in_progress", 1, 1, 1, 0),  # done, but its test is not green
        "P4": ("not_started", 1, 0, 1, 0),
        "P5": ("in_progress", 1, 1, 0, 0),  # done, but nothing tests it
        "P6": ("not_started", 0, 0, 0, 0),
    }


@pytest.mark.parametrize(
    ("features", "says"),
    [([("A-1", "P1", "Dome")], "status we do not know"), ([("A-1", "P18", "Done")], "no such")],
)
def test_a_tracker_that_is_not_understood_is_refused(
    script: Any, features: list[tuple[str, str, str]], says: str
) -> None:
    with pytest.raises(SystemExit, match=says):
        script.board(sheets(features, []), AT)


def test_a_missing_problem_or_column_is_refused(script: Any) -> None:
    short = sheets([], [])
    del short["Problem Mapping"][5]
    with pytest.raises(SystemExit, match="P1 to P17"):
        script.board(short, AT)
    renamed = sheets([], [])
    renamed["Features"][0] = ("Feature ID", "Feature", "Sprint", "Problems", "Status")
    with pytest.raises(SystemExit, match="Problems addressed"):
        script.board(renamed, AT)


def test_the_script_runs_with_the_python_of_the_system(tmp_path: Path) -> None:
    """That one is older than ours, and it is the one with openpyxl."""
    python = shutil.which("python3", path="/usr/bin")
    tracker = SCRIPT.parent.parent / "docs" / "TRUSTGRID-Feature-and-Test-Plan.xlsx"
    if python is None or not tracker.exists():
        pytest.skip("no system python3, or no tracker")
    if subprocess.run([python, "-c", "import openpyxl"], capture_output=True).returncode:  # noqa: S603
        pytest.skip("the system python3 has no openpyxl")
    before, out = tracker.read_bytes(), tmp_path / "problems.json"
    done = subprocess.run(  # noqa: S603
        [python, str(SCRIPT), "--out", str(out)], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert tracker.read_bytes() == before
    assert len(ProblemCoverageBoard.model_validate(json.loads(out.read_text())).items) == 17
