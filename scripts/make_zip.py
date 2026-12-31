# /// script
# requires-python = ">=3.12"
# ///
"""Pack the project into one .zip for another computer.

    uv run scripts/make_zip.py                       into backups/, named after the date and time
    uv run scripts/make_zip.py --out /some/file.zip

Only what the project consists of goes in. Installed packages, data, backups, caches, test output
and .env stay out. What is left is then read: a database, a private key, an access token, a
password or this computer's own secret stops everything, and no file is written. The file and the
kind of secret are named, never the secret. The archive is readable by its owner only. Standard
library only.

`findings` is the one check; scan_secrets.py uses it too. It reads text in UTF-8 and UTF-16, and
looks into .zip, .gz and .tar files. What it does not find:

* A random value that has no known form is found by its look, next to a name such as `secret` or
  `password`. Some look like words by chance: about one in seven with 20 characters, one in
  seventeen with 40, and one in four of the short ones.
* A password made of words, one of fewer than 10 characters, and a short one (below 20) next to
  another name than `password`, `passwd`, `passphrase` or `pwd`.
* Anything in other packed formats (.bz2, .xz, .7z), in encrypted files, or in pictures.

A made-up value that looks real is allowed by the words `not a secret` on its line.
"""

import argparse
import base64
import gzip
import hashlib
import io
import math
import os
import re
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOP = "TrustGrid"  # the folder the archive unpacks to

# Whatever else lies in the project folder is named on screen and left out: a list of what to take
# cannot forget the private file that someone puts there tomorrow.
PARTS = (
    ".env.example",
    ".gitignore",
    "CONTRIBUTING.md",
    "Makefile",
    "README.md",
    "backend",
    "docs",
    "frontend",
    "scripts",
)
KNOWN_LEFT_OUT = {
    ".tools",
    ".env",
    "data",
    "backups",
    ".hypothesis",
    ".ruff_cache",
    ".git",
    ".claude",
}
# Folders and files with these names are left out wherever they are ...
ANYWHERE = {
    ".venv",
    "node_modules",
    "__pycache__",
    ".hypothesis",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".vite",
    ".coverage",
    ".env",
    ".DS_Store",
    "Thumbs.db",
}
# ... and these only here, because the product has folders of its own called coverage and data.
AT = {
    "backend/htmlcov",
    "backend/dist",
    "backend/data",
    "frontend/coverage",
    "frontend/dist",
    "frontend/test-results",
    "frontend/playwright-report",
}
LEFT_OUT_ENDINGS = (".pyc", ".tsbuildinfo", ".swp", "~")

DATABASE = re.compile(r"\.(?:db|sqlite3?)(?:-wal|-shm|-journal)?$")
KEY_ENDINGS = (".pem", ".key", ".p12", ".pfx", ".jks", ".ppk")
LOGIN_FILES = {".netrc", "_netrc", "netrc"}
NAMED_SECRET = re.compile(r"(?i)SECRET|KEY$|PASSWORD|TOKEN$")  # settings that hold a secret

# The example token of GitHub's own documentation, which a test uses as something to recognise.
PUBLISHED_EXAMPLES = (b"ghp_16C7e42F292c6912E7710c838347Ae178B4a",)
ALLOWED = b"not a secret"
LARGEST = 50_000_000  # of an unpacked file; more is not read into memory
DEEPEST = 4  # archives in archives


def random_looking(value: bytes) -> bool:
    """Whether a text is drawn at random, as real secrets are, and not made of words."""
    text = value.decode("utf-8", "replace")
    if not (re.search(r"[0-9]", text) and re.search(r"[A-Za-z]", text)) or made_up(value):
        return False
    # Mostly words: SuperSecretValue-1, access-token-value-7. In a random text they are rare.
    words = re.findall(r"[A-Z]?[a-z]{3,}|[A-Z]{4,}", text)
    if 2 * sum(map(len, words)) >= len(text):
        return False
    counts = Counter(text)
    bits = -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())
    # Bits for each character. Words stay below it. A short text cannot reach what a long one can.
    return bits >= min(3.0 if re.fullmatch(r"[0-9a-fA-F]+", text) else 3.6, enough(len(text)))


def enough(length: int) -> float:
    return 0.85 * math.log2(length)


def made_up(value: bytes) -> bool:
    return re.search(rb"(?i)0123|1234|abcd|xxxx|0000|example", value) is not None


def real(value: bytes) -> bool:
    """For a form that says by itself what it is: anything but a placeholder."""
    return value not in PUBLISHED_EXAMPLES and not made_up(value)


def unpublished(value: bytes) -> bool:
    return value not in PUBLISHED_EXAMPLES


def real_basic(value: bytes) -> bool:
    """HTTP Basic is `name:password` in base64."""
    try:
        password = base64.b64decode(value, validate=True).partition(b":")[2]
    except ValueError:
        return False
    return len(password) >= 8 and random_looking(password)


# The ends of lines, also as they are written inside a string.
_NL = rb"(?:\\r|\\n|\s)"
# Letters every match contains (looking for those first is ten times faster), what it is, how it
# looks, and what the group `value` (without one: the whole match) must be like.
SECRETS: tuple[tuple[bytes, str, re.Pattern[bytes], Callable[[bytes], bool]], ...] = (
    (
        b"PRIVATE KEY",  # PEM and PGP, with or without a passphrase
        "a private key",
        re.compile(
            rb"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
            rb"(?:" + _NL + rb"{1,8}[A-Za-z][A-Za-z-]{0,40}: [^\r\n\\]{0,200}){0,10}"
            rb"" + _NL + rb"*[A-Za-z0-9+/=]{40}"
        ),
        unpublished,
    ),
    (
        b"PuTTY-User-Key-File",
        "a private key",
        re.compile(
            rb"PuTTY-User-Key-File-\d+:(?:(?!PuTTY-User)[\s\S]){0,20000}?Private-Lines: \d+"
            rb"" + _NL + rb"+[A-Za-z0-9+/=]{40}"
        ),
        unpublished,
    ),
    (
        b"",
        "an AWS access key",
        re.compile(rb"\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b"),
        unpublished,
    ),
    (
        b"",
        "a GitHub token",
        re.compile(rb"\b(?:gh[opsur]_[A-Za-z0-9]{36}|github_pat_\w{60,})\b"),
        unpublished,
    ),
    (
        b"gl",
        "a GitLab token",
        re.compile(
            rb"\bgl(?:pat|dt|rt|cbt|ptt|oas|ft|soat|agent|imt|ffct)-(?P<value>[A-Za-z0-9_-]{20,})"
        ),
        real,
    ),
    (
        b"xox",
        "a Slack token",
        re.compile(rb"\bxox[abeprs]-\d{8,}-\d{8,}-[A-Za-z0-9-]{16,}"),
        unpublished,
    ),
    (
        b"hooks.slack",
        "a Slack webhook address",
        re.compile(
            rb"hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/"
            rb"[A-Za-z0-9_/-]{0,80}/(?P<value>[A-Za-z0-9]{20,})"
        ),
        real,
    ),
    (
        b"eyJ",
        "a signed token",
        re.compile(rb"\beyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}"),
        unpublished,
    ),
    (b"AIza", "a Google API key", re.compile(rb"\bAIza[A-Za-z0-9_-]{35}\b"), unpublished),
    (
        b"k_live_",
        "a live payment key",
        re.compile(rb"\b[rs]k_live_[A-Za-z0-9]{20,}\b"),
        unpublished,
    ),
    (
        b"sk-",
        "an AI provider's key",
        re.compile(rb"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{32,}"),
        unpublished,
    ),
    (b"npm_", "an npm token", re.compile(rb"\bnpm_[A-Za-z0-9]{36}\b"), unpublished),
    (b"pypi-", "a PyPI token", re.compile(rb"\bpypi-[A-Za-z0-9_-]{50,}"), unpublished),
    (
        b"AccountKey",
        "an Azure storage key",
        re.compile(
            rb"""AccountKey["']?\s{0,4}[:=]\s{0,4}["']?(?P<value>[A-Za-z0-9+/]{40,}={0,2})"""
        ),
        real,
    ),
    (
        b"",  # the form of TRUSTGRID_MFA_ENCRYPTION_KEY: 32 bytes in URL-safe base64
        "an encryption key",
        re.compile(
            rb"""(?i:encryption_?key)["']?\s{0,4}[:=]\s{0,4}["']?(?P<value>[A-Za-z0-9_-]{43}=)"""
        ),
        real,
    ),
    (
        b"uthorization",
        "a login in a header",
        re.compile(
            rb"""(?i:authorization)["']?\s{0,4}[:=,]\s{0,4}[bf]?["'`]?(?i:bearer)\s{1,4}"""
            rb"""(?P<value>[A-Za-z0-9+/=._~-]{16,})"""
        ),
        random_looking,
    ),
    (
        b"uthorization",
        "a login in a header",
        re.compile(
            rb"""(?i:authorization)["']?\s{0,4}[:=,]\s{0,4}[bf]?["'`]?(?i:basic)\s{1,4}"""
            rb"""(?P<value>[A-Za-z0-9+/]{12,}={0,2})"""
        ),
        real_basic,
    ),
)
# These are for text only: in a picture everything looks random.
IN_TEXT: tuple[tuple[bytes, str, re.Pattern[bytes], Callable[[bytes], bool]], ...] = (
    (  # a line of a .netrc file
        b"machine",
        "a login for a machine",
        re.compile(
            rb"\bmachine\s+\S{1,200}\s+login\s+\S{1,200}\s+(?:account\s+\S{1,200}\s+)?"
            rb"password\s+(?P<value>\S{8,})"
        ),
        random_looking,
    ),
    (  # a value next to a name that says what it is: SECRET = "...", token: '...'
        b"",
        "a random text given to a name for secrets",
        re.compile(
            rb"""(?ix) (?:secret|passw(?:or)?d|token|api_?key|access_?key|private_?key)
            [\w-]{0,40} ["']? \s{0,4} (?::\s{0,4}\w{1,40}\s{0,4})? [:=] \s{0,4} ["']?
            (?P<value>[A-Za-z0-9+/=_-]{20,}) (?![A-Za-z0-9+/=_.(\[-])"""
        ),
        random_looking,
    ),
    (  # shorter, or with punctuation: in quotes
        b"",
        "a password",
        re.compile(
            rb"""(?ix) (?:passw(?:or)?d|passphrase|pwd) ["']? \s{0,4} (?::\s{0,4}str\s{0,4})? [:=]
            \s{0,4} (?P<quote>["']) (?![\w+/=-]{20,}(?P=quote))
            (?P<value>[^\s"'`]{10,80}) (?P=quote)"""
        ),
        random_looking,
    ),
    (  # ... or up to the end of the line, without the brackets of a piece of code
        b"",
        "a password",
        re.compile(
            rb"""(?ix) (?:passw(?:or)?d|passphrase|pwd) ["']? \s{0,4} [:=] [ \t]{0,4}
            (?![\w+/=-]{20,}(?:\s|\Z)) (?P<value>[^\s"'`()\[\]{}<>,;]{10,80})
            (?:[ \t]+\#[^\n]*)? [ \t]* (?:\r?\n|\Z)"""
        ),
        random_looking,
    ),
    (
        b"://",
        "a password in an address",
        re.compile(rb"://[^\s/:@\"'<>{}$]+:(?P<value>[^\s/:@\"'<>{}$]{10,})@"),
        random_looking,
    ),
)


class Refused(Exception):
    """The archive is not made; the message says why and never shows the secret itself."""


def wanted(root: Path) -> Iterator[Path]:
    """Every file that belongs in the archive, always in the same order."""
    for name in PARTS:
        start = root / name
        if start.is_symlink():
            raise Refused(f"{name} is a link; the archive takes real files only")
        if start.is_file():
            yield start
        for folder, folders, files in os.walk(start):
            here = Path(folder)
            folders[:] = sorted(d for d in folders if not left_out(root, here / d))
            for file in sorted(files):
                if not left_out(root, here / file):
                    yield here / file


def left_out(root: Path, path: Path) -> bool:
    name = path.name
    return (
        name in ANYWHERE
        or (name.startswith(".env.") and name != ".env.example")
        or name.endswith(LEFT_OUT_ENDINGS)
        or path.relative_to(root).as_posix() in AT
        or path.is_symlink()  # it may lead out of the project
    )


def settings_in(file: Path) -> Iterator[tuple[str, str]]:
    """The names and values of a .env file."""
    if file.is_file():
        for line in file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            match = re.match(
                r"""\s*(?:export\s+)?(\w+)\s*=\s*(?:"([^"]*)"|'([^']*)'|(.*?)(?:(?:^|\s)#.*)?$)""",
                line,
            )
            if match:
                yield match[1], (match[2] or match[3] or match[4] or "").strip()


def own_secrets(root: Path) -> list[bytes]:
    """The secrets this computer uses, to make sure that none of them was copied into a file."""
    found: list[str] = []
    folders = {root / "data", root / "backend" / "data"}
    settings = [(Path.cwd(), name, value) for name, value in os.environ.items()]
    for file in (root / ".env", root / "backend" / ".env"):
        settings += [(file.parent, name, value) for name, value in settings_in(file)]
    for base, name, value in settings:
        if NAMED_SECRET.search(name):
            found.append(value)
        elif name.upper() == "TRUSTGRID_DATA_DIR" and value:
            # The launcher starts from the project folder, the API from where it is started.
            folders |= {root / value, base / value}
    for folder in folders:
        if (folder / "jwt-secret").is_file():
            found.append((folder / "jwt-secret").read_text(encoding="utf-8", errors="replace"))
    return [text.strip().encode() for text in found if len(text.strip()) >= 12]


def as_utf_8(data: bytes) -> bytes:
    """Text in UTF-16, as Windows tools write it, in the form that the patterns know."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace").encode()
    first, second = data[:8192:2], data[1:8192:2]  # every other byte of plain text is 0
    if len(second) >= 8:
        if second.count(0) > 0.7 * len(second) and first.count(0) < 0.1 * len(first):
            return data.decode("utf-16-le", "replace").encode()
        if first.count(0) > 0.7 * len(first) and second.count(0) < 0.1 * len(second):
            return data.decode("utf-16-be", "replace").encode()
    return data


def unpacked(name: str, data: bytes) -> Iterator[tuple[str, bytes]]:
    """The files inside a packed one; nothing for any other file. Raises when it cannot be read."""
    if data.startswith(b"PK\x03\x04"):  # an office document is a .zip as well
        with zipfile.ZipFile(io.BytesIO(data)) as packed:
            for entry in packed.infolist():
                if entry.file_size > LARGEST:
                    raise OverflowError
                yield entry.filename, packed.read(entry)
    elif data.startswith(b"\x1f\x8b\x08") or name.endswith((".gz", ".tgz")):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            content = stream.read(LARGEST + 1)
        if len(content) > LARGEST:
            raise OverflowError
        yield re.sub(r"\.gz$", "", re.sub(r"\.tgz$", ".tar", name)), content
    elif data[257:262] == b"ustar" or name.endswith(".tar"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as files:
            for member in files:
                content_of = files.extractfile(member) if member.isfile() else None
                if content_of is not None:
                    yield member.name, content_of.read()


def findings(name: str, data: bytes, own: list[bytes], depth: int = 0) -> list[tuple[int, str]]:
    """What must not leave the computer in one file, with the line (0: the file as a whole)."""
    lower = name.lower()
    # A database, and the files SQLite puts beside one that is in use.
    begins = (b"SQLite format 3\x00", b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
    if data.startswith(begins) or DATABASE.search(lower):
        return [(0, "a database")]
    if lower.endswith(KEY_ENDINGS):
        return [(0, "a key file")]
    if lower.rpartition("/")[2] in LOGIN_FILES:
        return [(0, "a login for a machine")]
    data = as_utf_8(data)
    if any(secret in data for secret in own):
        return [(0, "this computer's own secret")]
    found: set[tuple[int, str]] = set()
    for start, what, pattern, is_real in SECRETS + (() if b"\0" in data[:8192] else IN_TEXT):
        for match in pattern.finditer(data) if start in data else ():
            first = data.rfind(b"\n", 0, match.start()) + 1
            last = data.find(b"\n", match.end())
            if (
                is_real(match["value"] if "value" in pattern.groupindex else match[0])
                and ALLOWED not in data[first : last if last >= 0 else len(data)]
            ):
                found.add((data.count(b"\n", 0, match.start()) + 1, what))
    try:
        for inner, content in unpacked(lower, data):
            if depth == DEEPEST:
                return [(0, "a packed file that cannot be checked")]
            found |= {(0, what) for _, what in findings(inner, content, own, depth + 1)}
    except OverflowError:
        return [(0, "a packed file that is too large to check")]
    except (
        zipfile.BadZipFile, tarfile.TarError, zlib.error, EOFError, OSError, RuntimeError,
        NotImplementedError, ValueError,
    ):  # fmt: skip
        return [(0, "a packed file that cannot be checked")]
    return sorted(found)


def what_is_wrong(name: str, data: bytes, own: list[bytes]) -> str | None:
    """Why this content must not leave the computer, or None."""
    return next((what for _, what in findings(name, data, own)), None)


def make(root: Path, out: Path) -> tuple[int, str]:
    """Write the archive. Returns the number of files and the SHA-256 of the result."""
    own = own_secrets(root)
    if out.exists():
        raise Refused(f"{out} exists already; it is not replaced")
    if not out.parent.is_dir():
        raise Refused(f"there is no folder {out.parent}")
    problems: list[str] = []
    count = 0
    # mkstemp makes the file with mode 0600. It gets its name only when all is well.
    handle, partial = tempfile.mkstemp(prefix=".trustgrid-", suffix=".part", dir=out.parent)
    try:
        with (
            os.fdopen(handle, "wb") as stream,
            zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive,
        ):
            for path in wanted(root):
                name = path.relative_to(root).as_posix()
                data = path.read_bytes()
                problem = what_is_wrong(name, data, own)
                if problem:
                    problems.append(f"{name}: {problem}")
                    continue
                state = path.stat()
                when = max(time.localtime(state.st_mtime)[:6], (1980, 1, 1, 0, 0, 0))
                entry = zipfile.ZipInfo(f"{TOP}/{name}", when)
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.create_system = 3  # so that the mode below is understood
                entry.external_attr = (0o100755 if state.st_mode & 0o100 else 0o100644) << 16
                archive.writestr(entry, data)
                count += 1
        if problems:
            raise Refused(
                "these files must not leave this computer:\n  "
                + "\n  ".join(problems)
                + "\nNothing was written."
            )
        with zipfile.ZipFile(partial) as archive:
            broken = archive.testzip()
        if broken or not count:
            raise Refused(f"the archive could not be read back ({broken or 'it is empty'})")
        digest = hashlib.sha256(Path(partial).read_bytes()).hexdigest()
        os.replace(partial, out)
    except BaseException:
        Path(partial).unlink(missing_ok=True)
        raise
    return count, digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--out", type=Path, help="the .zip to write (default: into backups/)")
    args = parser.parse_args(argv)
    if args.out:
        out = args.out.expanduser().absolute()
    else:
        (ROOT / "backups").mkdir(mode=0o700, exist_ok=True)
        out = ROOT / "backups" / f"trustgrid-{datetime.now():%Y%m%d-%H%M%S}.zip"
    try:
        count, digest = make(ROOT, out)
    except (Refused, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for entry in sorted(ROOT.iterdir()):
        if entry.name not in PARTS and entry.name not in KNOWN_LEFT_OUT:
            print(f"left out, not part of the project: {entry.name}")
    print(f"saved {out}")
    print(f"{count} files, {out.stat().st_size / 1_000_000:.1f} MB, SHA-256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
