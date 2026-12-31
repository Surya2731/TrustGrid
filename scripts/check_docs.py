# /// script
# requires-python = ">=3.12"
# ///
"""Check the links in the documentation, offline (PLT-07-T02).

    uv run scripts/check_docs.py

A link to a file must lead to a file of the project, spelled exactly (macOS and Windows forgive a
wrong capital, Linux does not). A link to a heading must match one. An outside address is checked
for its form only: nothing is ever contacted. Standard library only.
"""

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
PLACES = ("README.md", "CONTRIBUTING.md", "docs", "frontend/README.md")

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$")
INLINE_CODE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
# [text](target "title") and ![alt](target); the target may stand in <angle brackets>.
LINK = re.compile(
    r"\]\(\s*(?:<([^<>\n]*)>|([^\s()]*(?:\([^\s()]*\)[^\s()]*)*))(?:\s+[\"'(].*?)?\s*\)"
)
# A space ends a target, so this is shown as text: the writer forgot to write %20.
NOT_A_LINK = re.compile(r"\]\(([^()\n]*\s[^()\n]*)\)")
REFERENCE = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*(?:<([^<>\n]*)>|(\S+))")
USED_REFERENCE = re.compile(r"\[([^\[\]]+)\]\[([^\[\]]*)\]")
HTML_LINK = re.compile(r"<(?:a|img|source)\b[^>]*?\b(?:href|src)\s*=\s*[\"']([^\"']*)[\"']", re.I)
HTML_ANCHOR = re.compile(r"<[a-z][^>]*?\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", re.I)


def text_lines(text: str) -> list[tuple[int, str]]:
    """The lines with their numbers, without code blocks and HTML comments."""
    text = re.sub(r"<!--.*?-->", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
    kept: list[tuple[int, str]] = []
    fence = ""
    for number, line in enumerate(text.splitlines(), 1):
        mark = FENCE.match(line)
        if fence:
            if mark and mark[1].startswith(fence) and not line.strip().strip(fence[0]):
                fence = ""
            continue
        if mark:
            fence = mark[1]
            continue
        kept.append((number, line))
    return kept


def slug(heading: str) -> str:
    """The anchor that GitHub and most viewers give a heading."""
    plain = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    plain = re.sub(r"[`*]|<[^>]+>", "", plain)
    return re.sub(r"[^\w\- ]", "", plain.strip().lower()).replace(" ", "-")


def anchors(text: str) -> set[str]:
    found: set[str] = set()
    seen: dict[str, int] = {}
    for _, line in text_lines(text):
        found.update(HTML_ANCHOR.findall(line))
        heading = HEADING.match(line)
        if heading:
            name = slug(heading[1])
            again = seen.get(name, 0)
            seen[name] = again + 1
            found.add(f"{name}-{again}" if again else name)
    return found


def links(text: str) -> list[tuple[int, str]]:
    """Every link target with its line. A reference that is defined nowhere is given as [name],
    and a link that a space has broken as (target)."""
    found: list[tuple[int, str]] = []
    used: list[tuple[int, str]] = []
    defined: set[str] = set()
    for number, raw in text_lines(text):
        line = INLINE_CODE.sub("", raw)
        reference = REFERENCE.match(line)
        if reference:
            defined.add(reference[1].lower())
            found.append((number, reference[2] or reference[3] or ""))
            continue
        found += [(number, m[1] or m[2] or "") for m in LINK.finditer(line)]
        found += [
            (number, f"({m[1]})")
            for m in NOT_A_LINK.finditer(line)
            if not LINK.match(line, m.start())
        ]
        found += [(number, m[1]) for m in HTML_LINK.finditer(line)]
        used += [(number, m[2] or m[1]) for m in USED_REFERENCE.finditer(line)]
    return found + [(number, f"[{name}]") for number, name in used if name.lower() not in defined]


def exact(root: Path, path: Path) -> bool:
    """True if the path exists and every part has these very capitals."""
    here = root
    for part in path.relative_to(root).parts:
        if not here.is_dir() or part not in {entry.name for entry in here.iterdir()}:
            return False
        here /= part
    return True


def problem_with(root: Path, page: Path, target: str) -> str | None:
    if target.startswith("["):
        return "no such reference on this page"
    if target.startswith("("):
        return "a space in a link must be written as %20"
    if not target:
        return "the link is empty"
    try:
        parts = urlsplit(target)
    except ValueError:
        return "not a valid address"
    if parts.scheme in ("http", "https"):
        host = parts.hostname or ""
        good = re.fullmatch(r"localhost|[a-z0-9-]+(\.[a-z0-9-]+)+", host)
        return None if good and "@" not in parts.netloc else "not a valid address"
    if parts.scheme == "mailto":
        return None if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", parts.path) else "not an address"
    if parts.scheme or parts.netloc:
        return "only http, https and mailto lead outside"
    if parts.path.startswith("/") or "\\" in parts.path:
        return "a link inside the project must be relative, with /"
    file = page
    if parts.path:
        file = Path(root / Path(*_flat(page.parent.relative_to(root), unquote(parts.path))))
        if ".." in file.parts:
            return "leads out of the project"
        if not exact(root, file):
            return "no such file"
    if parts.fragment:
        if file.suffix.lower() != ".md":
            return "only a .md page has headings"
        if unquote(parts.fragment) not in anchors(file.read_text(encoding="utf-8")):
            return "no such heading"
    return None


def _flat(folder: Path, target: str) -> list[str]:
    """The path from the project folder, with .. worked out. One .. too many stays."""
    parts: list[str] = [*folder.parts]
    for part in target.split("/"):
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return parts


def check(root: Path, places: tuple[str, ...] = PLACES) -> tuple[int, int, list[str]]:
    """The number of pages, the number of links, and every problem as page:line: text."""
    pages: list[Path] = []
    problems: list[str] = []
    for place in places:
        start = root / place
        if not start.exists():
            problems.append(f"{place}: this page is missing")
        pages += sorted(start.rglob("*.md")) if start.is_dir() else [start] * start.exists()
    count = 0
    for page in pages:
        for number, target in links(page.read_text(encoding="utf-8")):
            count += 1
            problem = problem_with(root, page, target)
            if problem:
                problems.append(
                    f"{page.relative_to(root).as_posix()}:{number}: {target}: {problem}"
                )
    return len(pages), count, problems


def main() -> int:
    pages, count, problems = check(ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{pages} pages, {count} links, {len(problems)} broken")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
