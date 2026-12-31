"""Make the numbers of the problem coverage board (UI-09) from the feature and test tracker.

    python3 scripts/export_problems.py

Reads docs/TRUSTGRID-Feature-and-Test-Plan.xlsx, never writes to it, and writes
backend/src/trustgrid/reporting/problems.json. The product reads only that file, so run this again
whenever the tracker has changed. Runs with the system python3, which has openpyxl.

A feature counts for a problem when the problem's id is in its "Problems addressed" cell, as on the
tracker's own Problem Mapping sheet, so one feature can count for several problems.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRACKER = ROOT / "docs" / "TRUSTGRID-Feature-and-Test-Plan.xlsx"
TARGET = ROOT / "backend" / "src" / "trustgrid" / "reporting" / "problems.json"
SHEETS = ("Features", "Test Cases", "Problem Mapping")
PROBLEMS = [f"P{n}" for n in range(1, 18)]
STATUSES = {"Done": "done", "In Progress": "in_progress", "Not Started": "not_started"}
GREEN = ("Green", "Refactored")  # what the tracker counts as green
NOTE = (
    "Green means that our own tests pass, on synthetic data. It does not mean that every attack of "
    "this kind is found or stopped, and nobody else has checked it. The counts come from the "
    "project's plan on the date shown. A feature can count for more than one problem, so the "
    "numbers of all problems together are higher than the number of features."
)


def table(rows, needed):
    """The rows under the heading as dictionaries, up to the first one without an id."""
    rows = iter(rows)
    heading = [str(c or "").strip() for c in next(rows)]
    missing = [name for name in needed if name not in heading]
    if missing:
        raise SystemExit("The tracker has no column named " + ", ".join(missing))
    found = []
    for row in rows:
        if not row or not row[0]:
            continue
        cells = zip(heading, row)  # noqa: B905 - python 3.9 has no strict
        found.append({h: str(v).strip() if v is not None else "" for h, v in cells if h})
    return found


def board(sheets, as_of):
    """The whole board, from the rows of the three sheets."""
    features = table(
        sheets["Features"], ("Feature ID", "Feature", "Sprint", "Problems addressed", "Status")
    )
    tests = table(sheets["Test Cases"], ("Feature ID", "Status"))
    mapping = table(
        sheets["Problem Mapping"],
        ("Problem", "Problem statement", "Main pillar", "Evidence in the Unit 42 report"),
    )
    mapping = [p for p in mapping if re.fullmatch(r"P\d+", p["Problem"])]  # not the footnote
    if [p["Problem"] for p in mapping] != PROBLEMS:
        raise SystemExit("The tracker does not list the problems P1 to P17, once each and in order")

    made = {}
    for f in features:
        if f["Status"] not in STATUSES:
            raise SystemExit(f"{f['Feature ID']} has a status we do not know: {f['Status']!r}")
        mine = [t["Status"] for t in tests if t["Feature ID"] == f["Feature ID"]]
        addressed = [p.strip() for p in f["Problems addressed"].split(",") if p.strip()]
        unknown = [p for p in addressed if p not in PROBLEMS]
        if unknown:
            raise SystemExit(f"{f['Feature ID']} names no such problem: {', '.join(unknown)}")
        made[f["Feature ID"]] = (
            addressed,
            {
                "id": f["Feature ID"],
                "name": f["Feature"],
                "sprint": f["Sprint"],
                "status": STATUSES[f["Status"]],
                "tests": len(mine),
                "tests_green": sum(status in GREEN for status in mine),
            },
        )
    return {
        "items": [
            problem(p, [f for addressed, f in made.values() if p["Problem"] in addressed])
            for p in mapping
        ],
        "as_of": as_of.isoformat(timespec="seconds"),
        "note": NOTE,
    }


def problem(row, features):
    done = [f for f in features if f["status"] == "done"]
    finished = [f for f in done if f["tests"] and f["tests_green"] == f["tests"]]
    begun = any(f["status"] != "not_started" or f["tests_green"] for f in features)
    all_finished = bool(features) and len(finished) == len(features)
    return {
        "id": row["Problem"],
        "statement": row["Problem statement"],
        "pillar": row["Main pillar"],
        "evidence": row["Evidence in the Unit 42 report"],
        "status": "done" if all_finished else "in_progress" if begun else "not_started",
        "features": features,
        "feature_count": len(features),
        "features_done": len(done),
        "tests": sum(f["tests"] for f in features),
        "tests_green": sum(f["tests_green"] for f in features),
    }


def read(path):
    try:
        import openpyxl
    except ImportError:
        raise SystemExit("This needs openpyxl, which the system python3 has") from None
    book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        return {name: list(book[name].iter_rows(values_only=True)) for name in SHEETS}
    finally:
        book.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Make the numbers of the problem coverage board.")
    parser.add_argument("--tracker", type=Path, default=TRACKER)
    parser.add_argument("--out", type=Path, default=TARGET)
    args = parser.parse_args(argv)
    found = board(read(args.tracker), datetime.now(timezone.utc))  # noqa: UP017 - python 3.9 has no UTC
    # Beside the target and then in its place, so nobody ever reads half a file.
    half = args.out.with_suffix(".tmp")
    half.write_text(json.dumps(found, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(half, args.out)
    items = found["items"]
    done = sum(p["status"] == "done" for p in items)
    print(f"{args.out}: {len(items)} problems, {done} of them done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
