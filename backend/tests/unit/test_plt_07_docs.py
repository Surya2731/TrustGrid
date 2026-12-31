"""PLT-07-T02: no link in the documentation is broken, and the check itself notices broken ones."""

import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from script_helpers import PROJECT, load_script

EXAMPLE_ENV = (PROJECT / ".env.example").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def script() -> ModuleType:
    return load_script("check_docs")


def _problems(script: ModuleType, root: Path, text: str) -> list[str]:
    (root / "docs").mkdir(exist_ok=True)
    (root / "docs" / "page.md").write_text(text, encoding="utf-8")
    found: list[str] = script.check(root, ("docs",))[2]
    return found


def test_plt_07_t02_no_broken_links(script: ModuleType) -> None:
    pages, links, problems = script.check(PROJECT)
    assert problems == []
    assert pages > 40  # the records and reports are included
    assert links > 40  # so the check cannot pass by finding nothing


def test_plt_07_t02_the_command_reports_and_fails(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    copy = tmp_path / "scripts" / "check_docs.py"
    copy.write_text((PROJECT / "scripts/check_docs.py").read_text(encoding="utf-8"))
    (tmp_path / "README.md").write_text("[a](gone.md)")
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(copy)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 1
    assert "README.md:1: gone.md: no such file" in result.stderr
    assert "CONTRIBUTING.md: this page is missing" in result.stderr


@pytest.mark.parametrize(
    "link",
    [
        "[a](gone.md)",
        "![a](gone.gif)",
        '[a](gone.md "a title")',
        "[a](<gone page.md>)",
        "[a](Page.md)",  # Linux tells capitals apart
        "[a](../../outside.md)",
        "[a](../docs/../../x.md)",
        "[a](/etc/passwd)",
        "[a](docs\\page.md)",
        "[a](file:///etc/passwd)",
        "[a](javascript:alert(1))",
        "[a](#no-such-heading)",
        "[a](other.md#no-such-heading)",
        "[a](picture.png#part)",
        "[a]()",
        "[a](https://)",
        "[a](https://not a host)",
        "[a](https://user:pw@example.com/)",
        "[a](http://[bad)",
        "[a][nowhere]",
        "[here]: gone.md",
        '<img src="gone.png" alt="">',
        '| cell | <a href="gone.md">x</a> |',
    ],
)
def test_plt_07_t02_broken_links_are_found(script: ModuleType, tmp_path: Path, link: str) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "other.md").write_text("# Other")
    (tmp_path / "docs" / "picture.png").write_bytes(b"x")
    (tmp_path.parent / "outside.md").write_text("not part of the project")
    assert len(_problems(script, tmp_path, f"# Page\n\n{link}\n")) == 1


@pytest.mark.parametrize(
    "link",
    [
        "[a](other.md)",
        "[a](./sub/../other.md)",
        "[a](../docs/other.md#second-part)",
        "[a](#page)",
        "[a](#page-1)",
        "[a](sub)",
        "[a](other.md) and [b](https://example.com/a_(b)?q=1#x)",
        "<https://example.com>",
        "[a](http://localhost:5173)",
        "[a](mailto:someone@example.com)",
        "[a][here]\n\n[here]: other.md",
        "`[a](gone.md)`",
        "```\n[a](gone.md)\n```",
        "~~~text\n```\n[a](gone.md)\n~~~",
        "<!-- [a](gone.md)\n[b](gone.md) -->",
        "- [ ] a task, and [x] another",
    ],
)
def test_plt_07_t02_good_links_pass(script: ModuleType, tmp_path: Path, link: str) -> None:
    (tmp_path / "docs" / "sub").mkdir(parents=True)
    (tmp_path / "docs" / "other.md").write_text("# Other\n\n## Second *part*\n")
    assert _problems(script, tmp_path, f"# Page\n\n# Page\n\n{link}\n") == []


@pytest.mark.parametrize(
    ("heading", "anchor"),
    [
        ("Quick start", "quick-start"),
        ("10. TDD workflow and quality gates", "10-tdd-workflow-and-quality-gates"),
        ("Setup & `make run`", "setup--make-run"),
        ("What's new?", "whats-new"),
        ("[A link](x.md) in it", "a-link-in-it"),
        ("snake_case stays", "snake_case-stays"),
    ],
)
def test_plt_07_t02_headings_become_the_anchors_readers_use(
    script: ModuleType, heading: str, anchor: str
) -> None:
    assert script.anchors(f"## {heading}\n") == {anchor}


def test_plt_07_documented_commands_and_settings_exist() -> None:
    """A page that names a command which is gone is as wrong as a dead link."""
    makefile = (PROJECT / "Makefile").read_text(encoding="utf-8")
    targets = set(re.findall(r"^([a-z][a-z0-9-]*):", makefile, re.MULTILINE))
    pages = [
        PROJECT / name
        for name in (
            "README.md",
            "CONTRIBUTING.md",
            "docs/ARCHITECTURE.md",
            "docs/LAPTOP-SETUP.md",
            "docs/portfolio/README.md",
            "docs/portfolio/RESUME-BULLETS.md",
        )
    ]
    launcher = (PROJECT / "scripts/trustgrid.py").read_text(encoding="utf-8")
    for page in pages:
        text = page.read_text(encoding="utf-8")
        named = set(re.findall(r"(?:`|^)make ([a-z][a-z0-9-]*)", text, re.MULTILINE))
        assert named <= targets, f"{page.name} names {named - targets}"
        for command, options in re.findall(r"scripts/trustgrid\.py ([a-z-]+)([^`\n]*)", text):
            assert f'add_parser("{command}"' in launcher, f"{page.name}: {command}"
            for option in re.findall(r"--[a-z-]+", options):
                assert f'"{option}"' in launcher, f"{page.name}: {option}"


def test_plt_07_the_demo_logins_in_the_readme_are_the_real_ones() -> None:
    from trustgrid.datagen.demo import DEMO_CUSTOMERS, DEMO_ENTERPRISES, DEMO_PASSWORD, DEMO_STAFF

    text = (PROJECT / "README.md").read_text(encoding="utf-8")
    logins = [email for email, _ in DEMO_STAFF]
    logins += [email for _, email in DEMO_ENTERPRISES]
    logins += [email for _, email, _ in DEMO_CUSTOMERS]
    for word in (*logins, DEMO_PASSWORD):
        assert f"`{word}`" in text
    assert "synthetic" in text


def test_plt_07_the_architecture_page_names_every_package() -> None:
    text = (PROJECT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    source = PROJECT / "backend/src/trustgrid"
    # detection and correlation are empty folders of the first plan.
    packages = {
        folder.name
        for folder in source.iterdir()
        if folder.is_dir() and any(f.name != "__init__.py" for f in folder.glob("*.py"))
    }
    table = text[text.index("## Where things are") : text.index("## From a log line")]
    missing = {name for name in packages - {"schemas"} if f"`{name}`" not in table}
    assert not missing
