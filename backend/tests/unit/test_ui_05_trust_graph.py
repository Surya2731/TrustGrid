"""UI-05: the trust map as a graph of owners, integrations and the data they reach (pure code)."""

from trustgrid.trustmap.graph import MapItem, build_trust_map
from trustgrid.trustmap.scopes import normalize_scopes


def item(
    name: str,
    *,
    owner: str | None = "ana@x.test",
    ownership: str = "ok",
    severity: str | None = None,
    scopes: list[str] | None = None,
    creates: list[str] | None = None,
    vendor: str = "Acme",
    org: str = "org",
    source: str = "entra",
) -> MapItem:
    return MapItem(
        id=f"id-{name}",
        organization_id=org,
        source=source,
        external_id=name,
        vendor=vendor,
        name=name,
        owner=owner,
        ownership=ownership,  # type: ignore[arg-type]
        worst_severity=severity,  # type: ignore[arg-type]
        scopes=normalize_scopes(scopes or []),
        can_create=creates or [],
    )


def kinds(result, kind: str) -> list[str]:  # type: ignore[no-untyped-def]
    return [n.label for n in result.nodes if n.type == kind]


def test_ui_05_integrations_owners_and_data_are_nodes_with_links_between_them() -> None:
    result = build_trust_map(
        [
            item("Mailer", scopes=["Mail.ReadWrite", "Files.Read.All"]),
            item("Cal", owner="bo@x.test", scopes=["Calendars.Read"]),
        ]
    )

    assert sorted(kinds(result, "integration")) == ["Cal", "Mailer"]
    assert sorted(kinds(result, "owner")) == ["ana@x.test", "bo@x.test"]
    assert sorted(kinds(result, "data")) == ["calendar", "files", "mail"]
    assert len([e for e in result.edges if e.kind == "owns"]) == 2
    reaches = {
        (e.target, e.access)
        for e in result.edges
        if e.kind == "reaches" and e.source == "i:id-Mailer"
    }
    assert reaches == {("d:org:mail", "write"), ("d:org:files", "read")}


def test_ui_05_t02_an_integration_with_no_owner_has_no_owner_node_and_is_marked() -> None:
    result = build_trust_map([item("Mailer", owner=None, ownership="none")])

    mailer = next(n for n in result.nodes if n.type == "integration")
    assert mailer.ownership == "none"
    assert kinds(result, "owner") == []
    assert [e for e in result.edges if e.kind == "owns"] == []


def test_ui_05_an_owner_who_left_is_marked_on_the_owner_and_the_integration() -> None:
    result = build_trust_map([item("Okta", ownership="departed", owner="gone@x.test")])

    owner = next(n for n in result.nodes if n.type == "owner")
    assert owner.ownership == "departed"
    assert next(n for n in result.nodes if n.type == "integration").ownership == "departed"


def test_ui_05_one_owner_of_many_integrations_is_one_node() -> None:
    result = build_trust_map([item("A"), item("B"), item("C", owner="ANA@x.test")])

    assert kinds(result, "owner") == ["ana@x.test"]
    assert len([e for e in result.edges if e.kind == "owns"]) == 3


def test_ui_05_what_one_integration_can_create_is_a_link_between_integrations() -> None:
    result = build_trust_map([item("A", creates=["entra:B"]), item("B")])

    creates = [e for e in result.edges if e.kind == "creates"]
    assert [(e.source, e.target) for e in creates] == [("i:id-A", "i:id-B")]


def test_ui_05_unrecognised_scopes_add_no_data_node() -> None:
    result = build_trust_map([item("A", scopes=["banana"])])

    assert kinds(result, "data") == []
    assert next(n for n in result.nodes if n.type == "integration").risk == "unknown"


def test_ui_05_data_is_shown_at_the_highest_access_of_each_integration() -> None:
    result = build_trust_map([item("A", scopes=["Mail.Read", "Mail.ReadWrite"])])

    (edge,) = [e for e in result.edges if e.kind == "reaches"]
    assert edge.access == "write"


def test_ui_05_the_riskiest_integrations_are_kept_when_there_are_too_many() -> None:
    many = [item(f"low{n:02d}", scopes=["openid"]) for n in range(10)]
    result = build_trust_map([*many, item("big", scopes=["full_access"])], max_integrations=3)

    assert result.truncated is True
    assert result.total_integrations == 11
    assert result.shown_integrations == 3
    assert "big" in kinds(result, "integration")


def test_ui_05_a_link_to_an_integration_that_was_left_out_is_not_drawn() -> None:
    items = [
        item("big", scopes=["full_access"], creates=["entra:low"]),
        item("low", scopes=["openid"]),
    ]
    result = build_trust_map(items, max_integrations=1)

    assert [e for e in result.edges if e.kind == "creates"] == []


def test_ui_05_the_same_input_in_any_order_gives_the_same_graph() -> None:
    items = [
        item("A", scopes=["Mail.Read"]),
        item("B", owner="bo@x.test", scopes=["repo"]),
        item("C", owner=None, ownership="none"),
    ]

    assert build_trust_map(items) == build_trust_map(list(reversed(items)))


def test_ui_05_organizations_do_not_share_nodes() -> None:
    result = build_trust_map(
        [item("A", org="one", scopes=["Mail.Read"]), item("B", org="two", scopes=["Mail.Read"])]
    )

    assert len(kinds(result, "data")) == 2  # one "mail" per organization
    assert len({n.key for n in result.nodes}) == len(result.nodes)


def test_ui_05_the_risk_filter_keeps_only_those_at_or_above() -> None:
    items = [item("hi", scopes=["full_access"]), item("lo", scopes=["openid"])]

    assert kinds(build_trust_map(items, min_risk="high"), "integration") == ["hi"]
    assert kinds(build_trust_map(items, vendor="nobody"), "integration") == []
    assert kinds(build_trust_map(items, category="profile"), "integration") == ["lo"]
