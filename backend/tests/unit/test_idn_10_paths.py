"""IDN-10: the privilege graph and the shortest path to administrator access (pure code)."""

import random
import time

import pytest

from trustgrid.identity.paths import (
    ESCALATION_PERMISSIONS,
    PrivilegeGraph,
    is_escalation_permission,
    key_of,
)


def graph_with_admin_role() -> PrivilegeGraph:
    g = PrivilegeGraph()
    g.add_edge(
        ("identity", "u1", "Una"),
        ("role", "Global Administrator", "Global Administrator"),
        "has_role",
    )
    g.mark_target(key_of("role", "Global Administrator"))
    return g


def test_idn_10_t01_a_user_who_holds_the_admin_role_has_a_path_of_one() -> None:
    result = graph_with_admin_role().shortest_path(key_of("identity", "u1"))

    assert result.found
    assert result.length == 1
    assert [n.label for n in result.nodes] == ["Una", "Global Administrator"]
    assert [e.kind for e in result.edges] == ["has_role"]


def test_idn_10_t02_the_shortest_multi_hop_path_is_returned_with_its_edges() -> None:
    g = PrivilegeGraph()
    user = ("identity", "u1", "Una")
    g.add_edge(user, ("group", "helpdesk", "Helpdesk"), "member_of")
    g.add_edge(("group", "helpdesk", "Helpdesk"), ("role", "ops", "Ops"), "has_role")
    g.add_edge(
        ("role", "ops", "Ops"), ("permission", "iam:PutRolePolicy", "iam:PutRolePolicy"), "grants"
    )
    g.add_edge(
        ("permission", "iam:PutRolePolicy", "x"),
        ("admin", "*", "Administrator access"),
        "escalates",
    )
    g.mark_target(key_of("admin", "*"))
    # a longer way round exists and must not be chosen
    g.add_edge(user, ("group", "a", "A"), "member_of")
    g.add_edge(("group", "a", "A"), ("group", "b", "B"), "member_of")
    g.add_edge(("group", "b", "B"), ("group", "helpdesk", "Helpdesk"), "member_of")

    result = g.shortest_path(key_of("identity", "u1"))

    assert result.length == 4
    assert [e.kind for e in result.edges] == ["member_of", "has_role", "grants", "escalates"]
    assert [n.type for n in result.nodes] == ["identity", "group", "role", "permission", "admin"]
    assert [n.label for n in result.nodes][3] == "iam:PutRolePolicy"  # the first label given wins


def test_idn_10_t03_an_isolated_identity_has_no_path() -> None:
    g = graph_with_admin_role()
    g.add_node(("identity", "loner", "Loner"))

    result = g.shortest_path(key_of("identity", "loner"))

    assert not result.found
    assert result.length is None
    assert result.nodes == []
    assert result.edges == []
    assert not result.depth_limited


def test_idn_10_t03_an_identity_the_graph_has_never_heard_of_has_no_path() -> None:
    assert not graph_with_admin_role().shortest_path(key_of("identity", "ghost")).found


def test_idn_10_t04_circular_group_nesting_terminates() -> None:
    g = PrivilegeGraph()
    g.add_edge(("identity", "u1", "U"), ("group", "a", "A"), "member_of")
    g.add_edge(("group", "a", "A"), ("group", "b", "B"), "member_of")
    g.add_edge(("group", "b", "B"), ("group", "a", "A"), "member_of")  # the cycle
    g.add_edge(("group", "b", "B"), ("group", "b", "B"), "member_of")  # and a group in itself

    assert not g.shortest_path(key_of("identity", "u1")).found

    g.add_edge(("group", "b", "B"), ("role", "root", "Root"), "has_role")
    g.mark_target(key_of("role", "root"))
    result = g.shortest_path(key_of("identity", "u1"))

    assert result.length == 3
    assert [n.label for n in result.nodes] == ["U", "A", "B", "Root"]


@pytest.mark.performance  # run by `make perf`: coverage tracing would be timed with it
def test_idn_10_t05_a_graph_of_50000_nodes_is_searched_in_under_two_seconds() -> None:
    rng = random.Random(7)  # noqa: S311 # nosec B311 - reproducible test data
    g = PrivilegeGraph()
    groups = [("group", f"g{i}", f"G{i}") for i in range(5_000)]
    for i, group in enumerate(groups):
        for parent in rng.sample(groups, 2):  # nesting, with cycles
            g.add_edge(group, parent, "member_of")
        g.add_edge(group, ("role", f"r{i % 500}", f"R{i % 500}"), "has_role")
    for r in range(500):
        g.add_edge(("role", f"r{r}", "x"), ("permission", f"p{r}", f"P{r}"), "grants")
    g.add_edge(("permission", "p7", "x"), ("admin", "*", "Administrator access"), "escalates")
    g.mark_target(key_of("admin", "*"))
    users = [("identity", f"u{i}", f"U{i}") for i in range(44_000)]
    for user in users:
        g.add_edge(user, rng.choice(groups), "member_of")
    assert g.node_count >= 50_000

    started = time.perf_counter()
    one = g.shortest_path(key_of("identity", "u100"))
    single = time.perf_counter() - started
    started = time.perf_counter()
    everyone = g.paths_to_targets()
    bulk = time.perf_counter() - started

    assert single < 2.0
    assert bulk < 2.0
    assert one.found == (key_of("identity", "u100") in everyone)


def test_idn_10_a_path_is_capped_at_the_depth_limit_and_says_so() -> None:
    g = PrivilegeGraph()
    chain = [("group", f"g{i}", f"G{i}") for i in range(15)]
    g.add_edge(("identity", "u1", "U"), chain[0], "member_of")
    for a, b in zip(chain, chain[1:], strict=False):
        g.add_edge(a, b, "member_of")
    g.add_edge(chain[-1], ("role", "root", "Root"), "has_role")
    g.mark_target(key_of("role", "root"))

    capped = g.shortest_path(key_of("identity", "u1"), max_depth=12)
    long = g.shortest_path(key_of("identity", "u1"), max_depth=20)

    assert not capped.found
    assert capped.depth_limited
    assert long.length == 16
    assert not long.depth_limited
    assert key_of("identity", "u1") not in g.paths_to_targets(max_depth=12)
    assert key_of("identity", "u1") in g.paths_to_targets(max_depth=20)


def test_idn_10_equal_paths_are_broken_the_same_way_every_time() -> None:
    def build(order: list[str]) -> PrivilegeGraph:
        g = PrivilegeGraph()
        for name in order:
            g.add_edge(("identity", "u1", "U"), ("role", name, name), "has_role")
            g.add_edge(("role", name, name), ("admin", "*", "Admin"), "escalates")
        g.mark_target(key_of("admin", "*"))
        return g

    first = build(["b", "a", "c"]).shortest_path(key_of("identity", "u1"))
    second = build(["c", "b", "a"]).shortest_path(key_of("identity", "u1"))

    assert [n.key for n in first.nodes] == [n.key for n in second.nodes]
    assert first.nodes[1].label == "a"  # the smallest key wins


@pytest.mark.parametrize("seed", range(5))
def test_idn_10_the_whole_estate_search_agrees_with_one_at_a_time(seed: int) -> None:
    rng = random.Random(seed)  # noqa: S311 # nosec B311 - reproducible test data
    g = PrivilegeGraph()
    nodes = [(rng.choice(["group", "role", "permission"]), f"n{i}", f"N{i}") for i in range(60)]
    for _ in range(120):
        g.add_edge(rng.choice(nodes), rng.choice(nodes), "member_of")
    users = [("identity", f"u{i}", f"U{i}") for i in range(30)]
    for user in users:
        g.add_edge(user, rng.choice(nodes), "member_of")
    for node in rng.sample(nodes, 3):
        g.mark_target(key_of(node[0], node[1]))
    everyone = g.paths_to_targets()

    for user in users:
        one = g.shortest_path(key_of("identity", user[1]))
        found = key_of("identity", user[1]) in everyone
        assert one.found == found
        if found:
            assert one.length == everyone[key_of("identity", user[1])].length
            assert [n.key for n in one.nodes] == [
                n.key for n in everyone[key_of("identity", user[1])].nodes
            ]


def test_idn_10_names_match_without_regard_to_case_or_blanks() -> None:
    g = PrivilegeGraph()
    g.add_edge(
        ("identity", "u1", "U"),
        ("role", "  Global Administrator ", "Global Administrator"),
        "has_role",
    )
    g.mark_target(key_of("role", "global administrator"))

    assert g.shortest_path(key_of("identity", "u1")).found


def test_idn_10_escalation_permissions_are_recognised() -> None:
    assert is_escalation_permission("iam:PutRolePolicy")
    assert is_escalation_permission(" IAM:attachuserpolicy ")
    assert is_escalation_permission("iam:*")  # a service wildcard includes them
    assert is_escalation_permission("iam:Put*")
    assert is_escalation_permission("Application.ReadWrite.All")
    assert not is_escalation_permission("s3:GetObject")
    assert not is_escalation_permission("iam:ListUsers")
    assert not is_escalation_permission("")
    assert "iam:passrole" in ESCALATION_PERMISSIONS


def test_idn_10_extra_escalation_permissions_can_be_added() -> None:
    assert not is_escalation_permission("custom:GrantAdmin")
    assert is_escalation_permission("custom:GrantAdmin", frozenset({"custom:grantadmin"}))
