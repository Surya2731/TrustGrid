"""ClickHouse event store for high-volume telemetry with DB-enforced tenant isolation (TEL-18).

PostgreSQL Row-Level Security (FND-20) does not reach ClickHouse. To enforce the same defense-in-
depth boundary inside ClickHouse itself, this module combines three independent walls:
  1. ClickHouse native ``ROW POLICY`` on ``{database}.events`` using the per-request custom setting
     ``SQL_trustgrid_org`` (fail-closed: unset or empty matches zero rows).
  2. Every HTTP request carries ``SQL_trustgrid_org=<organization_id>`` as a ClickHouse setting so
     the database engine evaluates the row policy on every read.
  3. Every query builder requires a non-empty ``organization_id`` (raising
     ``TenantScopeRequiredError`` otherwise) and binds all user-supplied filters strictly via typed
     ClickHouse HTTP query parameters (``param_*``) — zero value interpolation into SQL.
"""

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx

from trustgrid.core.config import Settings
from trustgrid.core.errors import ConfigError, TrustGridError
from trustgrid.core.logging import get_logger
from trustgrid.core.network import require_external_calls
from trustgrid.db.rls import ALL_ORGANIZATIONS
from trustgrid.schemas.event import Event

log = get_logger("trustgrid.db.clickhouse")

CH_ORG_SETTING = "SQL_trustgrid_org"
_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,62}$")

ClickHouseHttp = Callable[[str, str, bytes, dict[str, str]], tuple[int, bytes]]


class TenantScopeRequiredError(TrustGridError):
    """Raised when a tenant-scoped ClickHouse operation is invoked without an organization_id."""


class ClickHouseError(RuntimeError):
    """Raised when a ClickHouse HTTP call fails."""


@dataclass(frozen=True)
class ClickHouseEventRow:
    id: str
    organization_id: str
    ts: datetime
    source_type: str
    source_id: str
    surface: str
    actor_id: str
    actor_type: str
    actor_name: str
    action: str
    target_type: str | None
    target_id: str | None
    outcome: str
    src_ip: str | None
    device_id: str | None
    session_id: str | None
    geo: dict[str, Any] | None
    attributes: dict[str, Any]
    synthetic: bool


def safe_ch_ident(name: str, *, label: str = "identifier") -> str:
    if not _IDENT_RE.fullmatch(name):
        raise ConfigError(f"Invalid ClickHouse {label}: {name!r}")
    return name


def _require_org_id(organization_id: str) -> str:
    cleaned = (organization_id or "").strip()
    if not cleaned or cleaned == ALL_ORGANIZATIONS:
        raise TenantScopeRequiredError(
            "ClickHouse tenant queries require an explicit single organization_id"
        )
    return cleaned


def events_table_ddl(database: str) -> str:
    """Return production ClickHouse DDL for the monthly-partitioned ``events`` table."""
    db = safe_ch_ident(database, label="database")
    return f"""CREATE TABLE IF NOT EXISTS {db}.events (
    id String,
    organization_id LowCardinality(String),
    ts DateTime64(6, 'UTC'),
    source_type LowCardinality(String),
    source_id LowCardinality(String),
    surface LowCardinality(String),
    actor_id String,
    actor_type LowCardinality(String),
    actor_name String,
    action LowCardinality(String),
    target_type Nullable(String),
    target_id Nullable(String),
    outcome LowCardinality(String),
    src_ip Nullable(String),
    device_id Nullable(String),
    session_id Nullable(String),
    geo Nullable(String),
    attributes String,
    synthetic UInt8,
    ingested_at DateTime64(6, 'UTC') DEFAULT now64(6),
    INDEX idx_actor_id actor_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_src_ip assumeNotNull(src_ip) TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(ts)
ORDER BY (organization_id, ts, id)
SETTINGS index_granularity = 8192"""


def row_policy_ddl(database: str, app_role: str) -> str:
    """Return ClickHouse ROW POLICY DDL enforcing per-tenant isolation inside ClickHouse."""
    db = safe_ch_ident(database, label="database")
    role = safe_ch_ident(app_role, label="app_role")
    return (
        f"CREATE ROW POLICY OR REPLACE trustgrid_tenant_isolation ON {db}.events "
        f"FOR SELECT USING ("
        f"getSetting('{CH_ORG_SETTING}') = '{ALL_ORGANIZATIONS}' "
        f"OR organization_id = getSetting('{CH_ORG_SETTING}')"
        f") TO {role}"
    )


def _fmt_ch_dt(moment: datetime) -> str:
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return aware.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")


def _parse_ch_dt(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _default_http(method: str, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    resp = httpx.request(method, url, content=body, headers=headers, timeout=15.0)
    return resp.status_code, resp.content


class ClickHouseEventStore:
    """ClickHouse HTTP client with mandatory per-tenant DB isolation and typed parameters."""

    def __init__(
        self,
        settings: Settings,
        *,
        http_call: ClickHouseHttp | None = None,
    ) -> None:
        if not settings.clickhouse_url:
            raise ConfigError("TRUSTGRID_CLICKHOUSE_URL is required when event_store=clickhouse")
        self._settings = settings
        self._base_url = settings.clickhouse_url.rstrip("/")
        self._db = safe_ch_ident(settings.clickhouse_database, label="database")
        self._user = settings.clickhouse_user
        self._password = (
            settings.clickhouse_password.get_secret_value()
            if settings.clickhouse_password is not None
            else ""
        )
        self._app_role = safe_ch_ident(settings.clickhouse_app_role, label="app_role")
        self._http = http_call or _default_http

    @property
    def database(self) -> str:
        return self._db

    def _headers(self) -> dict[str, str]:
        hdrs = {
            "X-ClickHouse-User": self._user,
            "Content-Type": "text/plain; charset=utf-8",
        }
        if self._password:
            hdrs["X-ClickHouse-Key"] = self._password
        return hdrs

    def _execute(
        self,
        sql: str,
        *,
        org_setting: str,
        params: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> bytes:
        require_external_calls(self._settings, "clickhouse_event_store")
        qs_pairs: list[tuple[str, str]] = [
            ("database", self._db),
            (CH_ORG_SETTING, org_setting),
        ]
        if params:
            for k, v in sorted(params.items()):
                qs_pairs.append((f"param_{k}", v))
        if body is not None:
            qs_pairs.append(("query", sql))
            payload = body
        else:
            payload = sql.encode("utf-8")
        url = f"{self._base_url}/?{urlencode(qs_pairs)}"
        status, resp_body = self._http("POST", url, payload, self._headers())
        if not (200 <= status < 300):
            preview = resp_body[:300].decode("utf-8", "replace")
            raise ClickHouseError(f"ClickHouse query failed (HTTP {status}): {preview}")
        return resp_body

    def ping(self) -> bool:
        try:
            out = self._execute("SELECT 1", org_setting=ALL_ORGANIZATIONS)
            return out.strip() == b"1"
        except Exception:  # noqa: BLE001 - health check returns False on unreachable DB
            return False

    def ensure_schema(self, *, apply_row_policy: bool = True) -> None:
        """Create ClickHouse database, events table, and per-tenant ROW POLICY."""
        self._execute(
            f"CREATE DATABASE IF NOT EXISTS {self._db}",
            org_setting=ALL_ORGANIZATIONS,
        )
        self._execute(events_table_ddl(self._db), org_setting=ALL_ORGANIZATIONS)
        if apply_row_policy:
            self._execute(
                row_policy_ddl(self._db, self._app_role),
                org_setting=ALL_ORGANIZATIONS,
            )

    def insert_events(self, organization_id: str, events: Sequence[Event]) -> int:
        """Stream normalized events into ClickHouse strictly bound to ``organization_id``."""
        org = _require_org_id(organization_id)
        if not events:
            return 0
        lines: list[str] = []
        for ev in events:
            ev_org = getattr(ev, "organization_id", None)
            if ev_org is not None and ev_org != org:
                raise TenantScopeRequiredError(
                    "Refused mixed-organization event batch for ClickHouse insert"
                )
            doc = {
                "id": ev.id,
                "organization_id": org,
                "ts": _fmt_ch_dt(ev.ts),
                "source_type": ev.source_type.value,
                "source_id": ev.source_id,
                "surface": ev.surface.value,
                "actor_id": ev.actor.id,
                "actor_type": ev.actor.type.value,
                "actor_name": ev.actor.name,
                "action": ev.action,
                "target_type": ev.target.type if ev.target is not None else None,
                "target_id": ev.target.id if ev.target is not None else None,
                "outcome": ev.outcome.value,
                "src_ip": ev.src_ip,
                "device_id": ev.device_id,
                "session_id": ev.session_id,
                "geo": json.dumps(ev.geo.model_dump()) if ev.geo is not None else None,
                "attributes": json.dumps(ev.attributes, separators=(",", ":")),
                "synthetic": 1 if ev.synthetic else 0,
            }
            lines.append(json.dumps(doc, separators=(",", ":")))
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        self._execute(
            f"INSERT INTO {self._db}.events FORMAT JSONEachRow",
            org_setting=org,
            body=payload,
        )
        return len(lines)

    def query_events(
        self,
        organization_id: str,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        source_id: str | None = None,
        surface: str | None = None,
        actor_id: str | None = None,
        action: str | None = None,
        src_ip: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ClickHouseEventRow]:
        """Query events for ONE organization with DB-enforced row policy and typed params."""
        org = _require_org_id(organization_id)
        where = ["organization_id = {org_id:String}"]
        params: dict[str, str] = {
            "org_id": org,
            "limit": str(max(1, min(limit, 10_000))),
            "offset": str(max(0, offset)),
        }
        if since is not None:
            where.append("ts >= {since:DateTime64(6, 'UTC')}")
            params["since"] = _fmt_ch_dt(since)
        if until is not None:
            where.append("ts <= {until:DateTime64(6, 'UTC')}")
            params["until"] = _fmt_ch_dt(until)
        if source_id is not None:
            where.append("source_id = {source_id:String}")
            params["source_id"] = source_id
        if surface is not None:
            where.append("surface = {surface:String}")
            params["surface"] = surface
        if actor_id is not None:
            where.append("actor_id = {actor_id:String}")
            params["actor_id"] = actor_id
        if action is not None:
            where.append("action = {action:String}")
            params["action"] = action
        if src_ip is not None:
            where.append("src_ip = {src_ip:String}")
            params["src_ip"] = src_ip

        # All identifiers are validated by safe_ch_ident; all values use ClickHouse typed params.
        where_clause = " AND ".join(where)
        sql = (
            "SELECT id, organization_id, ts, "  # noqa: S608  # nosec B608
            "source_type, source_id, surface, "
            "actor_id, actor_type, actor_name, action, target_type, target_id, "
            "outcome, src_ip, device_id, session_id, geo, attributes, synthetic "
            f"FROM {self._db}.events FINAL "
            f"WHERE {where_clause} "
            "ORDER BY ts DESC "
            "LIMIT {limit:UInt32} OFFSET {offset:UInt32} "
            "FORMAT JSONEachRow"
        )
        raw = self._execute(sql, org_setting=org, params=params).decode("utf-8").strip()
        if not raw:
            return []
        rows: list[ClickHouseEventRow] = []
        for line in raw.splitlines():
            obj = json.loads(line)
            # Defense-in-depth assertion: reject any cross-tenant row even from a misconfigured DB.
            if obj.get("organization_id") != org:
                raise TenantScopeRequiredError("ClickHouse returned a cross-tenant row")
            geo_raw = obj.get("geo")
            attrs_raw = obj.get("attributes")
            rows.append(
                ClickHouseEventRow(
                    id=str(obj["id"]),
                    organization_id=str(obj["organization_id"]),
                    ts=_parse_ch_dt(str(obj["ts"])),
                    source_type=str(obj["source_type"]),
                    source_id=str(obj["source_id"]),
                    surface=str(obj["surface"]),
                    actor_id=str(obj["actor_id"]),
                    actor_type=str(obj["actor_type"]),
                    actor_name=str(obj["actor_name"]),
                    action=str(obj["action"]),
                    target_type=obj.get("target_type"),
                    target_id=obj.get("target_id"),
                    outcome=str(obj["outcome"]),
                    src_ip=obj.get("src_ip"),
                    device_id=obj.get("device_id"),
                    session_id=obj.get("session_id"),
                    geo=json.loads(geo_raw) if isinstance(geo_raw, str) and geo_raw else None,
                    attributes=json.loads(attrs_raw) if isinstance(attrs_raw, str) else {},
                    synthetic=bool(obj.get("synthetic", 0)),
                )
            )
        return rows

    def count_events(
        self,
        organization_id: str,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        source_id: str | None = None,
    ) -> int:
        org = _require_org_id(organization_id)
        where = ["organization_id = {org_id:String}"]
        params: dict[str, str] = {"org_id": org}
        if since is not None:
            where.append("ts >= {since:DateTime64(6, 'UTC')}")
            params["since"] = _fmt_ch_dt(since)
        if until is not None:
            where.append("ts <= {until:DateTime64(6, 'UTC')}")
            params["until"] = _fmt_ch_dt(until)
        if source_id is not None:
            where.append("source_id = {source_id:String}")
            params["source_id"] = source_id
        # All values bound via ClickHouse typed params.
        where_clause = " AND ".join(where)
        sql = f"SELECT count() FROM {self._db}.events FINAL WHERE {where_clause}"  # noqa: S608  # nosec B608
        raw = self._execute(sql, org_setting=org, params=params).decode("utf-8").strip()
        return int(raw or "0")

    def delete_expired(self, organization_id: str, *, cutoff: datetime) -> None:
        """Delete expired events for ONE organization inside ClickHouse (FND-26 parity)."""
        org = _require_org_id(organization_id)
        sql = (
            f"ALTER TABLE {self._db}.events DELETE "
            "WHERE organization_id = {org_id:String} "
            "AND ts < {cutoff:DateTime64(6, 'UTC')} "
            "SETTINGS mutations_sync = 1"
        )
        self._execute(
            sql,
            org_setting=org,
            params={"org_id": org, "cutoff": _fmt_ch_dt(cutoff)},
        )

    def delete_source(self, organization_id: str, *, source_id: str) -> None:
        """Purge all events for one source inside ONE organization (FND-11 parity)."""
        org = _require_org_id(organization_id)
        sql = (
            f"ALTER TABLE {self._db}.events DELETE "
            "WHERE organization_id = {org_id:String} "
            "AND source_id = {source_id:String} "
            "SETTINGS mutations_sync = 1"
        )
        self._execute(
            sql,
            org_setting=org,
            params={"org_id": org, "source_id": source_id},
        )
