"""PLT-02: the .zip for another computer holds the project and nothing private."""

import gzip
import io
import os
import sqlite3
import stat
import tarfile
import time
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

from script_helpers import PLANTED, PROJECT, VARIANTS, load_script

SECRET = "this-computers-own-secret-0123456789-abcdef"
KEY = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEabcd" * 8 + "\n-----END RSA PRIVATE KEY-----\n"


@pytest.fixture
def script() -> ModuleType:
    return load_script("make_zip")


@pytest.fixture(autouse=True)
def no_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("TRUSTGRID_"):
            monkeypatch.delenv(name)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A small project with everything that must and must not go in."""
    root = tmp_path / "TrustGrid"
    for name, text in {
        # what belongs in the archive, with the names that look like something else
        "README.md": "# hello",
        "Makefile": "run:",
        ".env.example": "TRUSTGRID_JWT_SECRET=",
        ".gitignore": "data/",
        "backend/src/trustgrid/audit/coverage.py": "x = 1",
        "backend/tests/data/logs/sample.json": "{}",
        "frontend/src/pages/coverage/Board.tsx": "export {}",
        "docs/adr/0001.md": "# one",
        "scripts/run.py": "pass",
        # what does not
        ".env": f"TRUSTGRID_JWT_SECRET={SECRET}  # mine",
        ".env.local": "A=1",
        "backend/.env": "A=1",
        "frontend/.env.production": "A=1",
        "data/trustgrid.db": "private",
        "data/jwt-secret": SECRET,
        "backups/old.tar.gz": "old",
        ".tools/bin/uv": "binary",
        ".hypothesis/a": "a",
        "backend/.hypothesis/b": "b",
        "backend/.venv/bin/python": "python",
        "backend/.coverage": "c",
        "backend/src/trustgrid/__pycache__/x.pyc": "x",
        "backend/.mypy_cache/x": "x",
        "backend/.pytest_cache/x": "x",
        "backend/.ruff_cache/x": "x",
        "frontend/node_modules/react/index.js": "x",
        "frontend/coverage/index.html": "x",
        "frontend/test-results/slot-0/trace.zip": "x",
        "frontend/dist/index.html": "x",
        "frontend/tsconfig.tsbuildinfo": "x",
        "notes-about-my-employer.txt": "private",
    }.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
    return root


BELONGS = {
    "README.md",
    "Makefile",
    ".env.example",
    ".gitignore",
    "backend/src/trustgrid/audit/coverage.py",
    "backend/tests/data/logs/sample.json",
    "frontend/src/pages/coverage/Board.tsx",
    "docs/adr/0001.md",
    "scripts/run.py",
}


def test_plt_02_the_archive_holds_the_project_and_nothing_else(
    script: ModuleType, project: Path, tmp_path: Path
) -> None:
    out = tmp_path / "out.zip"
    count, digest = script.make(project, out)
    with zipfile.ZipFile(out) as archive:
        assert set(archive.namelist()) == {f"TrustGrid/{name}" for name in BELONGS}
        assert archive.read("TrustGrid/README.md") == b"# hello"
    assert count == len(BELONGS)
    assert len(digest) == 64
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("name", "content", "why"),
    [
        ("docs/copy.txt", f"the secret is {SECRET}", "this computer's own secret"),
        ("backend/old.pem", "x", "a key file"),
        ("scripts/deploy.txt", KEY, "a private key"),
        ("docs/one-line.json", '{"k": "' + KEY.replace("\n", "\\n") + '"}', "a private key"),
        ("backend/fixtures/export.db", "x", "a database"),
        ("docs/id.ppk", "x", "a key file"),
        ("backend/.netrc", "x", "a login for a machine"),
        ("backend/logs.sqlite-wal", "x", "a database"),
        ("backend/logs.sqlite3-journal", "x", "a database"),
        *(("frontend/src/a.ts", text, what) for what, text in PLANTED.items()),
        *(("docs/a.md", text, what) for what, text in VARIANTS),
    ],
    ids=lambda text: text if len(text) < 45 and " " in text else "",
)
def test_plt_02_the_archive_refuses_secrets_without_showing_them(
    script: ModuleType, project: Path, tmp_path: Path, name: str, content: str, why: str
) -> None:
    file = project / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content)
    out = tmp_path / "out.zip"
    with pytest.raises(script.Refused) as caught:
        script.make(project, out)
    message = str(caught.value)
    assert f"{name}: {why}" in message
    assert SECRET not in message
    assert len(content) < 20 or content[-20:] not in message
    assert not out.exists()
    assert not list(tmp_path.glob(".trustgrid-*"))  # nor a half-made one


def test_plt_02_a_database_is_known_by_its_content(
    script: ModuleType, project: Path, tmp_path: Path
) -> None:
    file = project / "docs" / "harmless.txt"
    with sqlite3.connect(file) as database:
        database.execute("CREATE TABLE people (name TEXT)")
    with pytest.raises(script.Refused, match=r"harmless\.txt: a database"):
        script.make(project, tmp_path / "out.zip")


def test_plt_02_office_documents_are_looked_into(
    script: ModuleType, project: Path, tmp_path: Path
) -> None:
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as document:
        document.writestr("xl/sharedStrings.xml", f"<t>{SECRET}</t>")
    (project / "docs" / "plan.xlsx").write_bytes(packed.getvalue())
    with pytest.raises(script.Refused, match=r"plan\.xlsx: this computer's own secret"):
        script.make(project, tmp_path / "out.zip")
    (project / "docs" / "plan.xlsx").write_bytes(packed.getvalue()[:40])
    with pytest.raises(script.Refused, match="cannot be checked"):
        script.make(project, tmp_path / "out.zip")


def tar_of(name: str, data: bytes, mode: str = "w:gz") -> bytes:
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode=mode) as archive:  # type: ignore[call-overload]
        member = tarfile.TarInfo(name)
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    return packed.getvalue()


def zip_of(name: str, data: bytes) -> bytes:
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr(name, data)
    return packed.getvalue()


TOKEN = PLANTED["a GitHub token"].encode()
DATABASE = b"SQLite format 3\x00" + b"x" * 600


@pytest.mark.parametrize(
    ("name", "data", "why"),
    [
        ("dump.sql.gz", gzip.compress(TOKEN), "a GitHub token"),
        ("no-ending", gzip.compress(TOKEN), "a GitHub token"),
        ("copy.db.gz", gzip.compress(b"x"), "a database"),
        ("backup.tgz", tar_of("k.txt", DATABASE), "a database"),
        ("backup.tar.gz", tar_of("home/.netrc", b"x"), "a login for a machine"),
        ("backup.tar", tar_of("a.gz", gzip.compress(TOKEN), "w"), "a GitHub token"),
        ("a.zip", zip_of("b.zip", zip_of("c.txt", TOKEN)), "a GitHub token"),
        ("cut.gz", gzip.compress(TOKEN)[:-12], "a packed file that cannot be checked"),
        ("cut.tgz", tar_of("k.txt", DATABASE)[:-12], "a packed file that cannot be checked"),
        ("not-one.gz", b"hello", "a packed file that cannot be checked"),
        ("not-one.tgz", gzip.compress(b"hello"), "a packed file that cannot be checked"),
        ("big.gz", gzip.compress(bytes(50_000_001)), "a packed file that is too large to check"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_plt_02_packed_files_are_looked_into_or_refused(
    script: ModuleType, project: Path, tmp_path: Path, name: str, data: bytes, why: str
) -> None:
    (project / "docs" / name).write_bytes(data)
    with pytest.raises(script.Refused) as caught:
        script.make(project, tmp_path / "out.zip")
    assert f"docs/{name}: {why}\n" in str(caught.value)


def test_plt_02_a_harmless_packed_file_may_go_in(script: ModuleType) -> None:
    for name, data in (
        ("a.gz", gzip.compress(b"hello")),
        ("a.tgz", tar_of("a.txt", b"hello")),
        ("a.zip", zip_of("a.txt", b"hello")),
    ):
        assert script.what_is_wrong(name, data, []) is None


def test_plt_02_archives_in_archives_have_an_end(script: ModuleType) -> None:
    data = b"hello"
    for _ in range(12):
        data = zip_of("a.zip", data)
    assert script.what_is_wrong("a.zip", data, []) == "a packed file that cannot be checked"


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("what", ["a GitHub token", "a password", "this computer's own secret"])
def test_plt_02_text_in_utf_16_is_read(script: ModuleType, encoding: str, what: str) -> None:
    text = f"first line\n{PLANTED.get(what, SECRET)}\n"
    assert script.what_is_wrong("a.txt", text.encode(encoding), [SECRET.encode()]) == what


@pytest.mark.parametrize(
    "setting",
    [
        "TRUSTGRID_DATA_DIR=keep",
        "TRUSTGRID_DATA_DIR=./keep     # private",
        "export TRUSTGRID_DATA_DIR = 'keep'",
    ],
)
@pytest.mark.parametrize("env_file", [".env", "backend/.env"])
def test_plt_02_the_secret_in_a_data_folder_that_env_names_is_known(
    script: ModuleType, project: Path, tmp_path: Path, setting: str, env_file: str
) -> None:
    own = "only-words-in-this-secret-of-mine"
    (project / "keep").mkdir()
    (project / "keep" / "jwt-secret").write_text(own)
    (project / env_file).write_text(setting + "\n")
    (project / "docs" / "note.md").write_text(f"start it with {own}")
    with pytest.raises(script.Refused, match=r"note\.md: this computer's own secret"):
        script.make(project, tmp_path / "out.zip")


@pytest.mark.parametrize(
    "name",
    [
        "TRUSTGRID_JWT_SECRET",
        "TRUSTGRID_MFA_ENCRYPTION_KEY",
        "TRUSTGRID_SSO_CLIENT_SECRET",
        "SOME_OTHER_PASSWORD",
    ],
)
def test_plt_02_a_secret_that_is_only_in_the_environment_is_known(
    script: ModuleType, project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    own = "only-words-in-this-secret-of-mine"
    monkeypatch.setenv(name, own)
    (project / "docs" / "note.md").write_text(f"start it with {own}")
    with pytest.raises(script.Refused, match=r"note\.md: this computer's own secret") as caught:
        script.make(project, tmp_path / "out.zip")
    assert own not in str(caught.value)


def test_plt_02_a_file_of_repeated_beginnings_does_not_hold_up_the_check(
    script: ModuleType,
) -> None:
    text = b"PuTTY-User-" + b"Key-File-3: "
    started = time.process_time()
    script.what_is_wrong("a.txt", text * 20_000, [])
    assert time.process_time() - started < 5  # it took 20 seconds and more


def test_plt_02_made_up_keys_in_tests_are_no_secret(script: ModuleType) -> None:
    for text in (
        b"AKIAIOSFODNN7EXAMPLE",
        b"AKIAEXAMPLE00000RAO1",
        b"-----BEGIN PRIVATE KEY-----\nMIIabc\n",
        b"ghp_16C7e42F292c6912E7710c838347Ae178B4a",
        b"xoxb-123456789012-abcdefghij",
    ):
        assert script.what_is_wrong("a.py", text, []) is None


def test_plt_02_links_out_of_the_project_are_not_followed(
    script: ModuleType, project: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.txt").write_text("private")
    (project / "docs" / "folder").symlink_to(outside)
    (project / "docs" / "file.txt").symlink_to(outside / "private.txt")
    script.make(project, tmp_path / "out.zip")
    with zipfile.ZipFile(tmp_path / "out.zip") as archive:
        assert set(archive.namelist()) == {f"TrustGrid/{name}" for name in BELONGS}
    (project / "CONTRIBUTING.md").symlink_to(outside / "private.txt")
    with pytest.raises(script.Refused, match="CONTRIBUTING.md is a link"):
        script.make(project, tmp_path / "again.zip")


def test_plt_02_an_existing_file_is_never_replaced(
    script: ModuleType, project: Path, tmp_path: Path
) -> None:
    out = tmp_path / "out.zip"
    out.write_text("someone's work")
    with pytest.raises(script.Refused, match="exists already"):
        script.make(project, out)
    assert out.read_text() == "someone's work"


def test_plt_02_the_real_project_can_be_packed(
    script: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fails when a file that must not leave this computer has got into the project."""
    out = tmp_path / "real.zip"
    assert script.main(["--out", str(out)]) == 0, capsys.readouterr().err
    with zipfile.ZipFile(out) as archive:
        names = set(archive.namelist())
    for needed in (
        "Makefile",
        "README.md",
        ".env.example",
        "backend/uv.lock",
        "backend/pyproject.toml",
        "backend/src/trustgrid/api/app.py",
        "frontend/package-lock.json",
        "frontend/index.html",
        "scripts/trustgrid.py",
        "docs/LAPTOP-SETUP.md",
    ):
        assert f"TrustGrid/{needed}" in names, needed
    # Every page of the web app, also those in a folder called coverage.
    pages = PROJECT / "frontend/src/pages"
    for page in pages.rglob("*.tsx"):
        assert f"TrustGrid/{page.relative_to(PROJECT).as_posix()}" in names
    for name in names:
        parts = name.split("/")
        assert not {"node_modules", ".venv", ".tools", "backups", "__pycache__", ".env"} & set(
            parts
        )
        assert parts[1] != "data"
        assert not set('<>:"|?*\\') & set(name), f"Windows cannot store {name}"
        assert len(name) < 150, f"too long for Windows below a deep folder: {name}"
