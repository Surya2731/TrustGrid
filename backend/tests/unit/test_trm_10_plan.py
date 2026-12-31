"""TRM-10: the order of a revocation plan, who does each step, and the runbook text."""

import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.orm import Session, sessionmaker

from helpers import make_settings
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import HrRepository, IntegrationRepository
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID, Organization
from trustgrid.trustmap.revocation import (
    PHASES,
    Plan,
    plan_filename,
    plan_markdown,
    revocation_plan,
    safe_markdown,
)

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)


def integration(name: str, vendor: str = "Acme", **more: Any) -> dict[str, Any]:
    return {
        "source": "entra",
        "external_id": name.lower(),
        "vendor": vendor,
        "name": name,
        "kind": "oauth_app",
        "owner": "ana@x.test",
        "scopes": ["Mail.Read"],
        **more,
    }


@pytest.fixture
def session(session_factory: sessionmaker[Session]) -> Any:
    with session_factory() as session:
        if OrganizationRepository(session).get(DEFAULT_ORGANIZATION_ID) is None:
            OrganizationRepository(session).add(
                Organization(id=DEFAULT_ORGANIZATION_ID, name="Default", created_at=NOW)
            )
        yield session


def plan(session: Session, *items: dict[str, Any], vendor: str = "acme") -> Plan:
    IntegrationRepository(session).add_many(list(items))
    return revocation_plan(session, make_settings(), vendor, NOW)


def order(made: Plan, phase: str = "suspend") -> list[str]:
    return [s.target for s in made.steps if s.phase == phase]


def test_trm_10_t01_suspend_then_disable_then_rotate_then_verify(session: Session) -> None:
    made = plan(session, integration("B"), integration("A"))
    assert [(s.order, s.phase, s.target) for s in made.steps] == [
        (1, "suspend", "A"),
        (2, "suspend", "B"),
        (3, "disable", "A"),
        (4, "disable", "B"),
        (5, "rotate", "A"),
        (6, "rotate", "B"),
        (7, "verify", "A"),
        (8, "verify", "B"),
        (9, "verify", "Acme"),
    ]


def test_trm_10_a_creator_goes_before_all_it_can_create_also_through_others(
    session: Session,
) -> None:
    made = plan(
        session,
        integration("A"),
        integration("B", can_create=["entra:a"]),
        integration("Other", vendor="Else", can_create=["entra:b"]),
        integration("C", can_create=["other"]),  # an id in the same source
        integration("D", can_create=["entra:nowhere"]),
    )
    found = order(made)
    assert found.index("C") < found.index("B") < found.index("A")
    assert order(made, "disable") == order(made, "rotate") == found
    assert "Other" not in found
    assert "Other" in order(made, "verify")


def test_trm_10_integrations_that_create_each_other_still_give_a_plan(session: Session) -> None:
    made = plan(
        session,
        integration("Leaf"),
        integration("X", can_create=["entra:y"]),
        integration("Y", can_create=["entra:x", "entra:leaf"]),
    )
    assert order(made) == ["X", "Y", "Leaf"]


@pytest.mark.parametrize(
    ("owner", "granted_by", "who", "note"),
    [
        ("ana@x.test", "bo@x.test", "ana@x.test", None),
        (None, "bo@x.test", "bo@x.test", "No owner is recorded. This is who granted"),
        ("  ", None, "Administrator of Microsoft Entra", "No owner is recorded. Name a person"),
        ("gone@x.test", "ana@x.test", "ana@x.test", "gone@x.test, has left. This is who"),
        ("gone@x.test", "Gone@x.test", "Administrator of Microsoft Entra", "has left. Name a"),
        ("gone@x.test", "left@x.test", "Administrator of Microsoft Entra", "so has left@x.test"),
        ("nobody.knows@x.test", None, "nobody.knows@x.test", None),
    ],
)
@pytest.mark.parametrize("enabled", [True, False])
def test_trm_10_t02_every_step_has_an_owner(
    session: Session,
    owner: str | None,
    granted_by: str | None,
    who: str,
    note: str | None,
    enabled: bool,
) -> None:
    HrRepository(session).add_many(
        [
            {"employee_id": n, "name": n, "email": f"{n}@x.test", "status": status}
            for n, status in (("ana", "active"), ("gone", "terminated"), ("left", "terminated"))
        ],
        synthetic=True,
    )
    made = plan(session, integration("A", owner=owner, granted_by=granted_by, enabled=enabled))

    assert all(s.owner.strip() for s in made.steps)
    for step in made.steps[:-1]:
        assert step.owner == who
        assert (note or "") in (step.owner_note or "")
        assert (step.owner_note is None) == (note is None)
    assert made.steps[-1].owner == "Security team"


def test_trm_10_the_impact_says_what_people_lose_and_what_is_not_known(session: Session) -> None:
    made = plan(
        session,
        integration(
            "A",
            scopes=["Files.ReadWrite.All", "x.y.z"],
            users=["a", "b", "A"],
            last_used=NOW - timedelta(days=3),
        ),
        integration("B", scopes=[], usage_known=False),
        integration("C", scopes=["repo"], usage_known=True),
    )
    impact = {s.target: s.impact for s in made.steps if s.phase == "suspend"}
    assert impact["A"] == (
        "A stops at once: read and change files; and 1 scope we do not recognise. 2 people "
        "authorised it, and it reaches everyone's data. Last used 3 days ago."
    )
    assert "what it can reach is not recorded" in impact["B"]
    assert "not reported" in impact["B"]
    assert "It was never used." in impact["C"]
    rotate = {s.target: s.action for s in made.steps if s.phase == "rotate"}
    assert "any password or key kept where it could read" in rotate["C"]  # it reads code
    assert "any password" not in rotate["A"]


def test_trm_10_a_thousand_integrations_are_planned_quickly(session: Session) -> None:
    items = [integration(f"N{n}", can_create=[f"entra:n{n + 1}"]) for n in range(1000)]
    started = time.process_time()
    made = plan(session, *items)
    assert time.process_time() - started < 10
    assert order(made)[:3] == ["N0", "N1", "N2"]
    assert len(made.steps) == 4001


@pytest.mark.parametrize(
    "text",
    [
        "# Heading", "[a](https://evil.test)", "![x](y)", "<script>alert(1)</script>", "**b** _i_",
        "`code`", "a\n\n# b", "a | b", "https://evil.test", "www.evil.test", "<https://evil.test>",
        "&lt;b&gt;", "- [ ] x", "1. x", "~~s~~", "\\", "a\u202eb",
    ],
)  # fmt: skip
def test_trm_10_t03_names_stay_plain_text_in_the_runbook(text: str) -> None:
    """Rendered for real: the runbook must give the text back, with no element made from it."""
    markdown = pytest.importorskip("markdown_it").MarkdownIt("commonmark").enable("table")
    html = markdown.render(f"- [ ] **Step 1: {safe_markdown(text)}**\n")
    shown = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    escaped = shown.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    assert html == f"<ul>\n<li>[ ] <strong>Step 1: {escaped}</strong></li>\n</ul>\n"


@pytest.mark.parametrize(
    ("vendor", "name"),
    [
        ("Acme Corp.", "revocation-plan-acme-corp-2026-12-25.md"),
        ("../../etc/passwd", "revocation-plan-etc-passwd-2026-12-25.md"),
        ('a"\r\nX: y', "revocation-plan-a-x-y-2026-12-25.md"),
        ("株式会社", "revocation-plan-vendor-2026-12-25.md"),
        ("a" * 300, f"revocation-plan-{'a' * 60}-2026-12-25.md"),
    ],
)
def test_trm_10_the_file_name_is_always_safe(vendor: str, name: str) -> None:
    assert plan_filename(Plan(vendor, NOW, 0, "")) == name


def test_trm_10_t03_the_runbook_has_every_phase_and_owner(session: Session) -> None:
    text = plan_markdown(plan(session, integration("A")))
    for number, (_, title) in enumerate(PHASES, 1):
        assert f"## {number}. {title}" in text
    assert "  - Who: ana@x.test\n" in text
    assert "Organization: Default" in text
