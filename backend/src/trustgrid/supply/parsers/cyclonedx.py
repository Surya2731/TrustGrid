"""A CycloneDX SBOM in JSON: pip and npm components and their dependency graph (TRM-07)."""

from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Manifest
from trustgrid.supply.names import canonical, clean, host_of
from trustgrid.supply.parsers.common import (
    MAX_LINKS,
    MAX_PACKAGES,
    Edge,
    Missing,
    Node,
    Problems,
    usable,
    walk,
)
from trustgrid.supply.versions import Ecosystem

_TYPES: dict[str, Ecosystem] = {"pypi": "pypi", "npm": "npm"}
# Parts that are never a pip or npm package, so nothing is missing when they are not checked.
_NEVER_PACKAGES = {
    "file", "operating-system", "device", "device-driver", "firmware", "data",
    "cryptographic-asset", "machine-learning-model",
}  # fmt: skip


def _objects(value: object) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def read_purl(purl: str) -> tuple[Ecosystem, str, str | None] | None:
    """`pkg:npm/%40scope/name@1.2.3?x=y` as (npm, @scope/name, 1.2.3); None if not pip or npm."""
    if purl[:4].lower() != "pkg:":
        return None
    body = purl[4:].lstrip("/").split("#", 1)[0].split("?", 1)[0]
    kind, _, rest = body.partition("/")
    ecosystem = _TYPES.get(kind.lower())
    if ecosystem is None or not rest:
        return None
    at = rest.rfind("@")
    if at <= rest.rfind("/"):  # none, or the @ of a scope written without %40
        at = len(rest)
    name, version = unquote(rest[:at]).strip("/"), unquote(rest[at + 1 :])
    return ecosystem, canonical(ecosystem, name), version or None


def _components(document: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Components can hold components; a list of what is left, not recursion."""
    waiting = _objects(document.get("components"))[::-1]
    count = 0
    while waiting:
        component = waiting.pop()
        count += 1
        if count > MAX_PACKAGES * 2:
            raise InvalidFileError("too_many_packages", "The SBOM lists too many components")
        yield component
        waiting.extend(_objects(component.get("components"))[::-1])


def _is_dev(component: dict[str, Any]) -> bool:
    if component.get("scope") == "excluded":
        return True
    return any(
        p.get("name") == "cdx:npm:package:development" and str(p.get("value")).lower() == "true"
        for p in _objects(component.get("properties"))
    )


def _ref(component: dict[str, Any]) -> str | None:
    ref = component.get("bom-ref")
    return ref if isinstance(ref, str) and ref else None


def _is_other(component: dict[str, Any]) -> bool:
    """Known to be something else (Maven, a Debian package, a file), not merely unclear."""
    purl = component.get("purl")
    if isinstance(purl, str) and purl[:4].lower() == "pkg:":
        kind, slash, _ = purl[4:].lstrip("/").partition("/")
        return bool(kind and slash) and kind.lower() not in _TYPES
    return component.get("type") in _NEVER_PACKAGES


def _missing_parts(
    document: dict[str, Any], graph: dict[str, list[str]], known: set[str], problems: Problems
) -> None:
    """What the SBOM itself says is not in it."""
    known = known | {ref for s in _objects(document.get("services")) if (ref := _ref(s))}
    named = dict.fromkeys(ref for needer, needs in graph.items() for ref in (needer, *needs))
    for ref in named:
        if ref not in known:
            read = read_purl(ref)
            problems.add(
                "named in the dependency graph but not among the components",
                name=read[1] if read else ref,
            )
    for composition in _objects(document.get("compositions")):
        if composition.get("aggregate") not in ("complete", "not_specified", None):
            problems.add("The SBOM says itself that it may not be complete")
            break


def _host(component: dict[str, Any]) -> str | None:
    """Where the component is downloaded from, when the SBOM says so."""
    for reference in _objects(component.get("externalReferences")):
        if reference.get("type") == "distribution" and (host := host_of(reference.get("url"))):
            return host
    return None


def _node(component: dict[str, Any]) -> Node:
    title = clean(str(component.get("name") or "unnamed"), 80)
    purl = component.get("purl")
    read = read_purl(purl) if isinstance(purl, str) else None
    if read is None or not usable(read[0], read[1]):
        return Node(title, None, title, None)
    ecosystem, name, version = read
    stated = version or component.get("version")
    text = clean(str(purl).split("?", 1)[0])
    exact = stated if isinstance(stated, str) and usable(ecosystem, name, stated) else None
    return Node(
        name, ecosystem, name, exact, _is_dev(component), text, package_host=_host(component)
    )


def parse_cyclonedx(document: dict[str, Any]) -> Manifest:
    if str(document.get("bomFormat", "")).lower() != "cyclonedx":
        raise InvalidFileError("bad_shape", "This is not a CycloneDX SBOM: no bomFormat")
    problems = Problems()
    nodes: dict[str, Node] = {}
    others: list[str] = []
    components = list(_components(document))
    real = {ref for c in components if (ref := _ref(c))}
    for number, component in enumerate(components):
        node = _node(component)
        if node.ecosystem is None and _is_other(component):
            others.append(node.title)
        elif node.ecosystem is None:
            problems.add("has no package URL that can be read, so it was left out", name=node.title)
        elif node.version is None:
            problems.remark(f"{node.name} has no readable version, so it counts as not pinned")
        ref = _ref(component)
        if ref is None or ref in nodes:  # two with one id: keep both, the second outside the graph
            ref = f"component {number}"
            while ref in real:  # somebody may have used that very text as an id
                ref += "'"
        nodes[ref] = node
    if others:
        shown = ", ".join(others[:5]) + (" and more" if len(others) > 5 else "")
        problems.remark(
            f"1 component is neither a pip nor an npm package, so it is not checked: {shown}"
            if len(others) == 1
            else f"{len(others):,} components are neither pip nor npm packages, so they are not "
            f"checked: {shown}"
        )

    metadata = document.get("metadata")
    main = metadata.get("component") if isinstance(metadata, dict) else None
    root = _ref(main) if isinstance(main, dict) else None
    graph: dict[str, list[str]] = {}
    links = 0
    for entry in _objects(document.get("dependencies")):
        needer, needs = entry.get("ref"), entry.get("dependsOn")
        if not isinstance(needer, str) or not isinstance(needs, list):
            continue
        links += len(needs)
        if links > MAX_LINKS:
            raise InvalidFileError(
                "too_many_links", f"The file has more than {MAX_LINKS:,} dependency links"
            )
        graph.setdefault(needer, []).extend(n for n in needs if isinstance(n, str))
    _missing_parts(document, graph, {*nodes, *([root] if root else [])}, problems)
    stated = any(graph.values())
    graph = {needer: [n for n in needs if n in nodes] for needer, needs in graph.items()}

    def edges(ref: str) -> Iterator[Edge]:
        for child in graph.get(ref, ()):
            yield child, ""

    direct: list[str]
    if root is not None and graph.get(root):
        direct = graph[root]
    elif any(graph.values()):
        needed = {child for children in graph.values() for child in children}
        direct = [ref for ref in nodes if ref not in needed]
    else:
        direct = list(nodes)
        if nodes and not stated:
            problems.add(
                "The SBOM does not say which package needs which, so all are shown as direct, and "
                "it may leave out what they pull in"
            )
    roots: list[tuple[str | Missing, str, bool]] = [(ref, "", False) for ref in direct]
    packages = walk(nodes, roots, edges, problems)
    return Manifest("cyclonedx", packages, problems.all(), problems.left_out)
