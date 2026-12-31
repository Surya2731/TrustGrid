"""FND-01: the repository tooling (lint, types, coverage gate) is enforced."""

import re
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _run_module(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_fnd_01_lint_and_typecheck_pass_on_clean_repo() -> None:
    for args in (["ruff", "check", "."], ["ruff", "format", "--check", "."], ["mypy", "src"]):
        result = _run_module(args, BACKEND)
        assert result.returncode == 0, f"{' '.join(args)} failed:\n{result.stdout}{result.stderr}"


def test_fnd_01_coverage_gate_fails_below_threshold(tmp_path: Path) -> None:
    config = tomllib.loads((BACKEND / "pyproject.toml").read_text())
    threshold = config["tool"]["coverage"]["report"]["fail_under"]
    assert threshold == 85

    (tmp_path / "sample.py").write_text(
        textwrap.dedent(
            """\
            def covered():
                a = 1
                a += 1
                a += 2
                a += 3
                a += 4
                return a


            def uncovered():
                b = 1
                b += 1
                return b
            """
        )
    )
    (tmp_path / "test_sample.py").write_text(
        "import sample\n\n\ndef test_covered():\n    assert sample.covered() == 11\n"
    )

    result = _run_module(
        [
            "pytest",
            "--rootdir",
            str(tmp_path),
            "-p",
            "no:cacheprovider",
            "--cov=sample",
            f"--cov-fail-under={threshold}",
            "-q",
        ],
        tmp_path,
    )

    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert re.search(r"Required test coverage of 85(\.0)?% not reached", output), output
