"""PLT-05-T04: the offline scan for secrets finds planted ones, and the project has none."""

import socket
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from script_helpers import PLANTED, PROJECT, RANDOM, load_script


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.syspath_prepend(str(PROJECT / "scripts"))

    def never(*_: Any, **__: Any) -> None:
        raise AssertionError("the scan is offline")

    monkeypatch.setattr(socket, "socket", never)
    return load_script("scan_secrets")


@pytest.mark.parametrize("what", list(PLANTED))
def test_plt_05_t04_a_planted_secret_is_found_and_not_shown(
    scan: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], what: str,
) -> None:  # fmt: skip
    folder = tmp_path / "backend" / "src"
    folder.mkdir(parents=True)
    (folder / "x.py").write_text(f"one = 1\n\n{PLANTED[what]}\n", encoding="utf-8")
    monkeypatch.setattr(scan, "ROOT", tmp_path)
    assert scan.main() == 1
    shown = capsys.readouterr().err
    assert f"backend/src/x.py:3: {what}" in shown
    assert RANDOM not in shown
    assert PLANTED[what][-20:] not in shown


def test_plt_05_t04_the_zip_and_the_scan_share_one_check(scan: ModuleType) -> None:
    import make_zip  # the one that the scan has imported  # noqa: PLC0415

    assert scan.findings is make_zip.findings
    assert scan.own_secrets is make_zip.own_secrets


def test_plt_05_t04_a_file_left_in_the_project_folder_is_read_too(
    scan: ModuleType, tmp_path: Path
) -> None:
    (tmp_path / "notes.txt").write_text(PLANTED["a GitHub token"], encoding="utf-8")
    (tmp_path / "copy.db").write_bytes(b"SQLite format 3\x00")
    for hidden in ("data", ".tools", "node_modules"):  # not part of the project
        (tmp_path / hidden).mkdir()
        (tmp_path / hidden / "x").write_text(PLANTED["a GitHub token"], encoding="utf-8")
    assert scan.scan(tmp_path) == (2, ["copy.db: a database", "notes.txt:1: a GitHub token"])


def test_plt_05_t04_this_computers_own_secret(
    scan: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", "only words but it is the one in use")
    (tmp_path / "README.md").write_text("run it with only words but it is the one in use")
    assert scan.scan(tmp_path)[1] == ["README.md: this computer's own secret"]


@pytest.mark.parametrize(
    "text",
    [
        'JWT_SECRET = "api-test-secret-0123456789-abcdefghij"',
        'password = "correct horse battery staple"',
        "token = secrets.token_urlsafe(32)",
        "refresh_token: RefreshTokenRecord2 = found",
        'secret = "SuperSecretValue-ABC123"',
        "TRUSTGRID_JWT_SECRET=      # REQUIRED, no default. Generate a long random value.",
        "http://localhost:5173/sso/callback",
        "https://user:${PASSWORD}@example.com",
        "key = 'AKIAIOSFODNN7EXAMPLE'",
        "Authorization: Bearer <your token>",
        "Authorization: Bearer some-access-token-value-7",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==",
        "https://hooks.slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
        "glpat-xxxxxxxxxxxxxxxxxxxx",
        "AccountKey=<key>;EndpointSuffix=core.windows.net",
        "TRUSTGRID_MFA_ENCRYPTION_KEY=  # 32 bytes, URL-safe base64",
        'password = form["new_password_2"]',
        "password: Wrong-Horse-Battery-9!",
        "the machine asks for a login and a password",
        "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----",
        f'token = "{RANDOM}"  # not a secret: a made-up one for the parser',
    ],
)
def test_plt_05_t04_words_and_published_examples_are_not_secrets(
    scan: ModuleType, text: str
) -> None:
    assert scan.findings("x.py", text.encode(), []) == []


def test_plt_05_t04_the_project_has_no_secrets(scan: ModuleType) -> None:
    count, problems = scan.scan(PROJECT)
    assert problems == []
    assert count > 500
