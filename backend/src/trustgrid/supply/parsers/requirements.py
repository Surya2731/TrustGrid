"""requirements.txt, as pip reads it (TRM-07).

Comments, line continuations, hashes, extras and markers are understood. Lines that point somewhere
else (-r, -c, -e, an address, a git repository, a local folder) are never followed or fetched: each
is listed as a problem. An address can hold a password, so messages never repeat one.
"""

import re
from collections.abc import Iterator
from dataclasses import replace

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Manifest, Package
from trustgrid.supply.names import clean, host_of, pip_name, split_requirement
from trustgrid.supply.parsers.common import PackageSet, Problems, usable
from trustgrid.supply.versions import MAX_PIP_CLAUSES, pip_clauses, spans_of

_MAX_LINES = 50_000  # requirements and options; packages have their own, lower limit
_MAX_LINE = 2000  # a requirement without its hashes; real ones are far shorter
_ARCHIVES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")
_WITH_FILE = {"-r": "-r", "--requirement": "-r", "-c": "-c", "--constraint": "-c"}


def _without_comment(line: str) -> str:
    """A # starts a comment at the start of a line or after a space (not inside an address)."""
    at = line.find("#")
    while at != -1:
        if at == 0 or line[at - 1].isspace():
            return line[:at]
        at = line.find("#", at + 1)
    return line


def _lines(text: str) -> Iterator[tuple[int, str]]:
    """Whole requirements with the number of their first line."""
    parts: list[str] = []
    start = 0
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        if not parts:
            start = number
        comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not comment:
            parts.append(line[:-1])
            continue
        parts.append("" if comment else line)
        whole = _without_comment("".join(parts)).strip()
        parts = []
        if whole:
            yield start, whole
    whole = _without_comment("".join(parts)).strip()
    if whole:
        yield start, whole


def _named(text: str) -> str | None:
    """The package an address, an archive or a folder is about, when it says so. Only ever a
    package name: the rest of an address can hold a password."""
    found = re.match(r"([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*@\s*(?:[a-z][a-z0-9+]*:/|[./])", text)
    if found is None:
        found = re.search(r"#(?:[^#]*&)?egg=([A-Za-z0-9._-]+)", text)
    if found is None:
        path = text.split(";", 1)[0].split("#", 1)[0].split("?", 1)[0].strip().replace("\\", "/")
        if "://" in path:
            path = path.split("://", 1)[1].partition("/")[2]
        file = path.rsplit("/", 1)[-1]
        if not file.lower().endswith(_ARCHIVES):
            return None
        found = re.match(r"([A-Za-z0-9._]+)-|([A-Za-z0-9._-]+?)-v?[0-9]", file)
        if found is not None and not file.lower().endswith(".whl"):  # name-with-dashes-1.0.zip
            found = re.match(r"([A-Za-z0-9._-]+?)-v?[0-9]", file)
    name = found[1] if found else None
    return pip_name(name) if name and usable("pypi", name) else None


def _option(line: str, number: int, problems: Problems) -> None:
    """A line that starts with - : what it points to is not in the list."""
    word = re.split(r"[\s=]", line, maxsplit=1)[0]
    if word in _WITH_FILE or line[:2] in ("-r", "-c") and not line.startswith("--"):
        short = _WITH_FILE.get(word, line[:2])
        rest = re.sub(r"^(--requirement|--constraint|-r|-c)[\s=]*", "", line)
        name = "another file" if "://" in rest or "@" in rest else clean(rest, 80)
        message = (
            f"{short} points to {name or 'another file'}, which is not read. Send in the output "
            "of `pip freeze` to cover everything"
        )
        if short == "-r":
            problems.add(message, number)
        else:  # it only limits versions, it adds no package
            problems.remark(message, number)
    elif word in ("-e", "--editable") or line.startswith("-e"):
        about = _named(re.sub(r"^(--editable|-e)[\s=]*", "", line))
        message = "an editable install (-e) has no published version to check, so it was left out"
        problems.add(message if about else message[0].upper() + message[1:], number, name=about)
    elif word in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
        problems.remark(
            f"{word} was skipped, but packages from another index may not be the public ones",
            number,
        )
    else:
        problems.remark(f"The option {clean(word, 40)} is not a package, so it was skipped", number)


def _elsewhere(line: str) -> bool:
    head = line.split(";", 1)[0].strip()
    return (
        "://" in head
        or head.startswith((".", "/", "~", "git+", "hg+", "svn+", "bzr+", "file:"))
        or "\\" in head
        or head.lower().endswith(_ARCHIVES)
        or re.match(r"[A-Za-z0-9._-]+\s*(?:\[[^\]]*\])?\s*@", head) is not None
    )


def parse_requirements(text: str) -> Manifest:
    packages, problems = PackageSet(), Problems()
    host: str | None = None  # of another index than the public one, for the whole file
    for count, (number, whole) in enumerate(_lines(text), 1):
        if count > _MAX_LINES:
            raise InvalidFileError(
                "too_many_packages", f"The file has more than {_MAX_LINES:,} lines to read"
            )
        if whole.startswith("-"):
            _option(whole, number, problems)
            if found := re.match(r"(?:-i|--index-url)[\s=]+(\S+)", whole):
                host = host_of(found[1])
            continue
        line = re.split(r"\s--?[A-Za-z]", whole, maxsplit=1)[0].strip()  # hashes and options
        if len(line) > _MAX_LINE:
            problems.add("This line is too long to be a requirement", number)
            continue
        if _elsewhere(line):
            about = _named(line)
            problems.add(
                f"{'installed' if about else 'This is installed'} from an address or a folder, "
                "not from the package index, so there is no published version to check",
                number,
                name=about,
            )
            continue
        parts = split_requirement(line)
        known = parts is not None and usable("pypi", parts[0])
        name = pip_name(parts[0]) if parts is not None and known else ""
        if parts is not None and known and parts[1].count(",") >= MAX_PIP_CLAUSES:
            problems.add(
                f"this line has more than {MAX_PIP_CLAUSES} version conditions, so it counts as "
                "any version",
                number,
                name=name,
            )
            packages.add(Package("pypi", name, None, clean(line), False, True, False, 1, (name,)))
            continue
        clauses = pip_clauses(parts[1]) if parts else None
        if parts is None or clauses is None or not known:
            about = name if parts and parts[1][:1] in tuple("=<>~!(") else None
            problems.add(
                f"{'this' if about else 'This'} line is not a requirement that pip would accept",
                number,
                name=about,
            )
            continue
        exact = next((v for op, v in clauses if op == "==="), None) or next(
            (v for op, v in clauses if op == "==" and not v.endswith(".*")), None
        )
        if exact is not None and not usable("pypi", parts[0], exact):
            problems.add("this line pins something that is not a version", number, name=name)
            continue
        if exact is None and spans_of("pypi", parts[1]) is None:
            problems.add(
                "the version range cannot be read, so it counts as any version", number, name=name
            )
        packages.add(
            Package("pypi", name, exact, clean(line), exact is not None, True, False, 1, (name,))
        )
    listed = [replace(p, package_host=host) for p in packages.all()]
    return Manifest("requirements", listed, problems.all(), problems.left_out)
