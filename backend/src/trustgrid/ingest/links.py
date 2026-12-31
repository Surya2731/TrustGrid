"""Validate one row of an access-links file (IDN-10).

An access-links file holds the edges of the privilege graph that an identity's own roles and
permissions files do not: who is in which group (and which group is in which), which role a group
holds, and which permission a role carries. One row is one edge:

    kind      from_type  source  from        to
    member_of identity   okta    bob         Helpdesk      an identity is in a group
    member_of group              Helpdesk    Staff         a group is in a group
    has_role  group              Helpdesk    Ops           a group holds a role
    grants    role               Ops         iam:PutRolePolicy   a role carries a permission

An identity is named by its source and external id (as imported earlier); groups, roles and
permissions are named freely. `from_type` can be left out: it is `identity` for member_of, `group`
for has_role and `role` for grants. Same protections as the other files: text is trimmed, refused
if it holds control or direction-override characters, length-limited and formula-defused, and
messages never echo the submitted value.
"""

from dataclasses import dataclass, field
from typing import Any

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.identities import _Row
from trustgrid.schemas.imports import RowError

LINK_COLUMNS = ("kind", "from_type", "source", "from", "to")
LINK_REQUIRED = ("kind", "from", "to")
# kind -> the types an edge of that kind can start from; the first is the default
LINK_KINDS: dict[str, tuple[str, ...]] = {
    "member_of": ("identity", "group"),
    "has_role": ("group",),
    "grants": ("role",),
}
_MAX_LENGTH = {"source": 64, "from": 255, "to": 255}


@dataclass
class ParsedLink:
    fields: dict[str, Any]
    neutralized: int = 0


@dataclass
class LinkRowResult:
    parsed: ParsedLink | None = None
    errors: list[RowError] = field(default_factory=list)


def _word(row: _Row, raw: dict[str, Any], name: str) -> str | None:
    value = raw.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    cleaned = row.text(name, value, limit=min(32, row.limits.max_cell_chars))
    return None if cleaned is None else cleaned.lower()


def parse_link(number: int, raw: dict[str, Any], limits: FileLimits) -> LinkRowResult:
    row = _Row(number, limits)
    fields: dict[str, Any] = {}

    kind = _word(row, raw, "kind")
    if kind is None and not row.errors:
        row.fail("kind", "missing_field", "kind is required")
    elif kind is not None and kind not in LINK_KINDS:
        row.fail("kind", "invalid_value", "kind must be member_of, has_role or grants")
        kind = None
    from_type = _word(row, raw, "from_type")
    if kind is not None:
        allowed = LINK_KINDS[kind]
        if from_type is None:
            from_type = allowed[0]
        if from_type not in allowed:
            row.fail(
                "from_type", "invalid_value", f"a {kind} row starts from " + " or ".join(allowed)
            )
            from_type = None
        fields["kind"] = kind
        if from_type is not None:
            fields["from_type"] = from_type

    for name in ("from", "to"):
        value = raw.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            row.fail(name, "missing_field", f"{name} is required")
            continue
        cleaned = row.text(name, value, limit=min(_MAX_LENGTH[name], limits.max_cell_chars))
        if cleaned is not None:
            fields[name] = cleaned

    if fields.get("from_type") == "identity":
        value = raw.get("source")
        if value is None or (isinstance(value, str) and not value.strip()):
            row.fail("source", "missing_field", "source is required for an identity")
        else:
            cleaned = row.text(
                "source", value, limit=min(_MAX_LENGTH["source"], limits.max_cell_chars)
            )
            if cleaned is not None:
                fields["source"] = cleaned

    if row.errors:
        return LinkRowResult(errors=row.errors)
    return LinkRowResult(ParsedLink(fields, row.neutralized))
