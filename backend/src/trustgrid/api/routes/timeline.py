"""The entity timeline (TEL-03): one identity, login, device or address, across every source."""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse, Timeline, TimelineAlias, TimelineEntry
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.repositories import EventRepository
from trustgrid.timeline.service import KINDS, Kind, resolve

router = APIRouter(prefix="/timeline", tags=["timeline"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.TIMELINE_READ))]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
    404: {"model": ErrorResponse, "description": "Nothing is known about this entity"},
}
MAX_PAGE = 500


def _utc(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=UTC)


@router.get(
    "",
    summary="Everything the events say about one entity",
    description=(
        "The events about an identity, a login, a device or an address, from every source, oldest "
        "first (ties by id, so paging never repeats or skips one). `entity` is an identity id, a "
        "login, a device id or an IP address; `entity_type` says which, or is worked out. For an "
        "identity the logins of the person it is linked to (IDN-09) are searched too, unless "
        "`aliases=false`; a login that someone else also holds is left out and listed in "
        "`excluded_logins`. Filter by `sources` (source types) and by time with `from` and `to`."
    ),
    operation_id="get_timeline",
    response_model=Timeline,
    responses=_ERRORS,
)
def get_timeline(
    request: Request,
    _: Reader,
    session: DbSession,
    entity: Annotated[str, Query(min_length=1, max_length=255)],
    entity_type: Annotated[str | None, Query(description="identity, user, device or ip")] = None,
    aliases: Annotated[bool, Query(description="Include the person's linked accounts")] = True,
    time_from: Annotated[datetime | None, Query(alias="from")] = None,
    time_to: Annotated[datetime | None, Query(alias="to")] = None,
    sources: Annotated[list[str] | None, Query(description="Source types to keep")] = None,
    order: Annotated[str, Query(pattern="^(asc|desc)$")] = "asc",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 100,
) -> Timeline:
    if entity_type is not None and entity_type not in KINDS:
        raise InvalidRequestError(f"entity_type must be one of: {', '.join(KINDS)}")
    since, until = _utc(time_from), _utc(time_to)
    if since is not None and until is not None and since > until:
        raise InvalidRequestError("`from` must not be after `to`")
    kind: Kind | None = entity_type
    who = resolve(session, request.app.state.settings, entity, kind, aliases=aliases)
    rows, total, by_source = EventRepository(session).timeline(
        who.kind,
        who.values,
        since=since,
        until=until,
        sources=tuple(sources or ()),
        newest_first=order == "desc",
        offset=(page - 1) * page_size,
        limit=page_size,
    )
    return Timeline(
        entity=entity,
        entity_type=who.kind,
        label=who.label,
        identity_id=who.identity_id,
        aliases=[
            TimelineAlias(
                identity_id=a.identity_id, source=a.source, login=a.login, name=a.name, via=a.via
            )
            for a in who.aliases
        ],
        logins=list(who.values),
        excluded_logins=list(who.excluded_logins),
        items=[
            TimelineEntry(
                id=r.id,
                ts=r.ts,
                source_type=r.source_type,
                source_id=r.source_id,
                surface=r.surface,
                action=r.action,
                outcome=r.outcome,
                actor_id=r.actor_id,
                actor_name=r.actor_name,
                actor_type=r.actor_type,
                target_type=r.target_type,
                target_id=r.target_id,
                src_ip=r.src_ip,
                device_id=r.device_id,
                session_id=r.session_id,
                geo=r.geo,
                synthetic=r.synthetic,
            )
            for r in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
        by_source=by_source,
    )
