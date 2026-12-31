# /// script
# requires-python = ">=3.12"
# ///
"""Look for secrets in the files of the project, offline (PLT-05-T04).

    uv run scripts/scan_secrets.py

It reads every file that would go into the project's archive, and whatever else lies in the project
folder except installed packages, data and caches. It ends with 1 when it finds something, says
where and what kind of secret it is, and never shows the secret. Standard library only; nothing is
contacted.

What counts as a secret, and what is not found, is written in make_zip.py: both use its `findings`.
"""

import os
import sys
from collections.abc import Iterator
from pathlib import Path

from make_zip import ANYWHERE, KNOWN_LEFT_OUT, ROOT, findings, left_out, own_secrets


def files(root: Path) -> Iterator[Path]:
    """Every file of the project, also one that somebody put there by mistake."""
    for folder, folders, names in os.walk(root):
        here = Path(folder)
        folders[:] = sorted(
            d
            for d in folders
            if d not in ANYWHERE
            and not (here == root and d in KNOWN_LEFT_OUT)
            and not left_out(root, here / d)
        )
        for name in sorted(names):
            if not left_out(root, here / name):
                yield here / name


def scan(root: Path) -> tuple[int, list[str]]:
    """The number of files read, and where something was found."""
    own, count, problems = own_secrets(root), 0, []
    for path in files(root):
        name = path.relative_to(root).as_posix()
        count += 1
        for line, what in findings(name, path.read_bytes(), own):
            problems.append(f"{name}:{line}: {what}" if line else f"{name}: {what}")
    return count, problems


def main() -> int:
    count, problems = scan(ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(
            f"{len(problems)} possible secrets in {count} files. Take each one out and replace it "
            "where it is used, because it may have been read already.",
            file=sys.stderr,
        )
        return 1
    print(f"no secrets in {count} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
