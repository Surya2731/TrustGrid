"""TRM-05: the blast radius of an integration or a vendor (pure code)."""

import random
import time

from trustgrid.trustmap.blast import BlastItem, blast_radius
from trustgrid.trustmap.scopes import is_org_wide, normalize_scope, normalize_scopes

_SCOPES = ["Mail.Read", "Files.ReadWrite.All", "repo", "openid", "chat:write"]


def item(
    name: str,
    *,
    vendor: str = "Acme",
    source: str = "entra",
    scopes: list[str] | None = None,
    users: list[str] | None = None,
    creates: list[str] | None = None,
) -> BlastItem:
    return BlastItem(
        id=f"id-{name}",
        source=source,
        external_id=name,
        vendor=vendor,
        name=name,
        scopes=normalize_scopes(scopes or []),
        users=users or [],
        can_create=creates or [],
    )


def test_trm_05_t01_a_vendor_with_three_integrations_reaches_the_union() -> None:
    items = [
        item("a", scopes=["Mail.ReadWrite"], users=["ana@x.test", "bo@x.test"]),
        item("b", source="google", scopes=["https://www.googleapis.com/auth/drive.readonly"],
             users=["bo@x.test", "cy@x.test"]),
        item("c", scopes=["Mail.Read", "Calendars.Read"], users=["di@x.test"]),
        item("other", vendor="Other", scopes=["repo"], users=["zed@x.test"]),
    ]  # fmt: skip
    result = blast_radius(items, vendor="acme")  # any case

    assert result.found is True
    assert [r.name for r in result.integrations] == ["a", "b", "c"]
    assert result.data == {"mail": "write", "files": "read", "calendar": "read"}  # the highest wins
    assert result.systems == ["entra", "google"]
    assert result.users == ["ana@x.test", "bo@x.test", "cy@x.test", "di@x.test"]
    assert "code" not in result.data  # another vendor's reach is not included
    assert result.risk == "high"


def test_trm_05_t02_an_integration_that_can_create_another_includes_its_reach() -> None:
    items = [
        item("a", scopes=["Application.ReadWrite.All"], creates=["b"]),
        item("b", scopes=["Mail.ReadWrite"], users=["ana@x.test"], creates=["github:c"]),
        item("c", source="github", scopes=["repo"], users=["bo@x.test"]),
        item("d", scopes=["Files.ReadWrite.All"]),  # nobody creates it
    ]
    result = blast_radius(items, integration_id="id-a")

    assert [(r.name, r.depth, r.via) for r in result.integrations] == [
        ("a", 0, None),
        ("b", 1, "a"),
        ("c", 2, "b"),
    ]
    assert result.data == {"cloud": "admin", "mail": "write", "code": "write"}
    assert result.users == ["ana@x.test", "bo@x.test"]
    assert result.systems == ["entra", "github"]


def test_trm_05_a_created_integration_can_name_its_source() -> None:
    items = [
        item("a", creates=["google:b"]),
        item("b", source="google", scopes=["repo"]),
        item("b", source="entra", scopes=["Mail.Read"]),  # the same id in another source
    ]
    result = blast_radius(items, integration_id="id-a")

    assert [r.source for r in result.integrations] == ["entra", "google"]
    assert result.data == {"code": "write"}


def test_trm_05_creation_in_a_circle_ends() -> None:
    items = [
        item("a", scopes=["repo"], creates=["b"]),
        item("b", scopes=["Mail.Read"], creates=["a", "b"]),
    ]
    result = blast_radius(items, vendor="Acme")

    assert [r.name for r in result.integrations] == ["a", "b"]


def test_trm_05_t03_an_unknown_vendor_is_an_empty_result_with_a_clear_message() -> None:
    result = blast_radius([item("a")], vendor="Nobody")

    assert result.found is False
    assert result.integrations == []
    assert result.data == {}
    assert result.users == []
    assert result.message is not None
    assert result.message.startswith("No integration")
    assert "Nobody" not in result.message  # the query is not echoed back into the text


def test_trm_05_an_unknown_integration_is_the_same() -> None:
    assert blast_radius([item("a")], integration_id="nope").found is False


def test_trm_05_a_scope_that_reaches_everyone_is_flagged_with_its_name() -> None:
    items = [
        item("a", scopes=["Files.Read.All", "User.Read"], users=["ana@x.test"]),
        item("b", scopes=["openid"]),
    ]
    wide = blast_radius(items, integration_id="id-a")
    narrow = blast_radius(items, integration_id="id-b")

    assert wide.organization_wide is True
    assert wide.organization_wide_scopes == ["Files.Read.All"]
    assert narrow.organization_wide is False


def test_trm_05_scopes_we_do_not_recognise_add_no_data_and_no_false_comfort() -> None:
    result = blast_radius([item("a", scopes=["banana"])], vendor="Acme")

    assert result.found is True
    assert result.data == {}
    assert result.unrecognised_scopes == 1
    assert result.risk == "unknown"


def test_trm_05_t04_a_thousand_integrations_take_under_a_second() -> None:
    rng = random.Random(3)  # noqa: S311 # nosec B311 - reproducible test data
    items = [
        item(
            f"i{n}",
            vendor="Big" if n % 50 == 0 else f"V{n % 40}",
            scopes=rng.sample(_SCOPES, 2),
            users=[f"u{rng.randrange(500)}@x.test" for _ in range(5)],
            creates=[f"i{rng.randrange(1000)}" for _ in range(3)],
        )
        for n in range(1000)
    ]  # fmt: skip
    started = time.perf_counter()
    result = blast_radius(items, vendor="Big")
    elapsed = time.perf_counter() - started

    assert result.found is True
    assert len(result.integrations) > 20  # reached through creation
    assert elapsed < 1.0


def test_trm_05_org_wide_rule() -> None:
    wide = [
        "Files.Read.All",
        "Directory.ReadWrite.All",
        "admin:org",
        "full_access",
        "User.ReadWrite.All",
    ]
    narrow = ["User.Read", "openid", "repo", "chat:write", "Mail.Send", "banana"]
    assert all(is_org_wide(normalize_scope(s)) for s in wide)
    assert not any(is_org_wide(normalize_scope(s)) for s in narrow)
