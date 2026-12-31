"""PLT-03: `make ci` runs every gate, passes on a clean tree, and fails when a gate fails."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parents[3]
MAKE = shutil.which("make")

pytestmark = pytest.mark.skipif(MAKE is None, reason="make is not installed")


def _make(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [MAKE or "make", "-C", str(PROJECT), *args],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, **(env or {})},
    )


def _ci_recipe_targets() -> list[str]:
    dry = _make("--dry-run", "ci")
    assert dry.returncode == 0, dry.stderr
    return dry.stdout.splitlines()


def test_plt_03_t01_ci_target_runs_every_gate() -> None:
    commands = "\n".join(_ci_recipe_targets())
    for gate in (
        "ruff check",
        "ruff format --check",
        "mypy src",
        "pytest --cov",
        "bandit",
    ):
        assert gate in commands, f"`make ci` does not run: {gate}"


def test_plt_03_t01_ci_gates_run_in_a_sensible_order() -> None:
    commands = "\n".join(_ci_recipe_targets())
    order = [commands.index(g) for g in ("ruff check", "mypy src", "pytest --cov", "bandit")]
    assert order == sorted(order)


def test_plt_03_t01_ci_does_not_need_the_network() -> None:
    commands = "\n".join(_ci_recipe_targets())
    assert "pip-audit" not in commands  # `make audit` is separate because it needs internet


def test_plt_03_t01_ci_is_documented_in_help() -> None:
    result = _make("help")
    assert re.search(r"^\s+ci\s+\S", result.stdout, re.MULTILINE)


def test_plt_03_t02_coverage_below_threshold_fails_the_coverage_gate() -> None:
    """Run the real coverage gate on one tiny test file with an unreachable threshold.

    A narrow run keeps this test from re-running the whole suite (and from recursing).
    """
    result = _make(
        "coverage",
        "COV_MIN=100",
        "PYTEST_ARGS=tests/unit/test_scaffold_smoke.py",
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert re.search(r"Required test coverage of 100(\.0)?% not reached", output), output


def test_plt_03_t02_coverage_gate_passes_when_the_threshold_is_met() -> None:
    result = _make(
        "coverage",
        "COV_MIN=0",
        "PYTEST_ARGS=tests/unit/test_scaffold_smoke.py",
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_plt_03_t02_ci_target_depends_on_the_coverage_gate() -> None:
    makefile = (PROJECT / "Makefile").read_text()
    assert re.search(r"^ci:.*\bcoverage\b", makefile, re.MULTILINE)
    assert re.search(r"fail_under\s*=\s*85", (PROJECT / "backend" / "pyproject.toml").read_text())


def test_plt_03_the_frontend_gates_are_part_of_ci() -> None:
    commands = "\n".join(_ci_recipe_targets())
    for gate in (
        "eslint",
        "prettier --check",
        "tsc -b --noEmit",
        "vitest run --coverage",
        "playwright test",
    ):
        assert gate in commands, f"`make ci` does not run: {gate}"
    assert "npm audit" not in commands  # needs the network: it belongs to `make audit`
