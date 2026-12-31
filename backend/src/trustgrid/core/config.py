"""Typed, environment-based settings (FND-02).

Every setting is read from a TRUSTGRID_* environment variable (or a local .env file).
Defaults are safe: debug off, no wildcard CORS, containment in dry-run, no outbound calls.
Secrets are held as SecretStr so they never show up in repr() or logs.
"""

import base64
import os
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    Field,
    SecretStr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy.engine import make_url

from trustgrid.core.errors import ConfigError
from trustgrid.identity.risk import CATEGORIES
from trustgrid.schemas.user import Role

ENV_PREFIX = "TRUSTGRID_"
DEFAULT_DB_URL = "sqlite:///./data/trustgrid.db"
MIN_SECRET_LENGTH = 32
SOURCE_TAG = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "test", "prod"] = "dev"
    debug: bool = False
    db_url: str = DEFAULT_DB_URL
    jwt_secret: SecretStr
    access_token_minutes: int = Field(default=15, gt=0)
    refresh_token_days: int = Field(default=7, gt=0)
    # A session ends this long after the sign-in, however often it was renewed.
    session_max_days: int = Field(default=30, gt=0)
    lockout_threshold: int = Field(default=5, gt=0)
    lockout_minutes: int = Field(default=15, gt=0)
    # Key that protects the stored authenticator-app secrets (a Fernet key). Required in
    # production; in dev and test one is derived from the JWT secret.
    mfa_encryption_key: SecretStr | None = None
    # Key management & rotation (FND-21): local KEK (default), HashiCorp Vault Transit, or AWS KMS.
    kms_provider: Literal["local", "vault", "aws_kms"] = "local"
    kms_key_id: str | None = None
    kms_vault_url: str | None = None
    kms_vault_mount: str = "transit"
    kms_vault_token: SecretStr | None = None
    kms_vault_namespace: str | None = None
    kms_aws_region: str = "us-east-1"
    kms_aws_access_key_id: SecretStr | None = None
    kms_aws_secret_access_key: SecretStr | None = None
    kms_aws_endpoint: str | None = None
    kms_previous_keys: Annotated[list[SecretStr], NoDecode] = []
    # Roles that must enrol an authenticator app before doing anything else. Unset: admin and
    # enterprise in production, nobody in dev and test. Set but empty: nobody.
    require_mfa_for: Annotated[list[str] | None, NoDecode] = None
    mfa_challenge_minutes: int = Field(default=5, gt=0)
    stale_days: int = Field(default=60, gt=0)
    unused_permission_days: int = Field(default=90, gt=0)
    timebound_max_days: int = Field(default=7, gt=0)
    admin_roles: Annotated[list[str], NoDecode] = []
    break_glass_accounts: Annotated[list[str], NoDecode] = []
    escalation_permissions: Annotated[list[str], NoDecode] = []
    path_max_depth: int = Field(default=12, ge=2, le=50)
    generic_names: Annotated[list[str], NoDecode] = []
    shared_hosts_threshold: int = Field(default=5, ge=2)
    shared_hosts_window_hours: int = Field(default=24, gt=0)
    shared_lookback_days: int = Field(default=30, gt=0)
    risk_weights: Annotated[dict[str, int], NoDecode] = {}
    key_max_age_days: int = Field(default=90, gt=0)
    key_max_age_standard_days: int = Field(default=180, gt=0)
    dormant_integration_days: int = Field(default=90, gt=0)
    correlation_candidate_threshold: float = Field(default=0.6, gt=0, lt=0.95)
    data_dir: Path = Path("./data")
    import_max_bytes: int = Field(default=25 * 1024 * 1024, gt=0)
    # Log ingest (TEL-02): the most records read from one file, and the most quarantined records
    # kept per organization (more are counted but not stored, so a bad feed cannot fill the disk).
    ingest_max_records: int = Field(default=1_000_000, gt=0)
    # Detection rules (TEL-05): a folder of your own rule files (default: data_dir/rules), and the
    # most events one rule run reads (the newest are kept; the response says if older were left
    # out).
    rules_dir: Path | None = None
    detect_max_events: int = Field(default=500_000, gt=0)
    # Alerts and incidents (TEL-04, TEL-09): the same rule and entity again within the first gap is
    # one alert; alerts that share a person, device or address within the second are one incident.
    # The scheduler looks for new alerts on its own unless detect_auto is off.
    alert_merge_minutes: int = Field(default=10, ge=0, le=1440)
    incident_window_minutes: int = Field(default=120, ge=1, le=10080)
    detect_auto: bool = True
    # Supply chain (TRM-08): a folder of your own advisory files (default: data_dir/advisories).
    advisories_dir: Path | None = None
    # Collectors (TEL-17): the scheduler runs inside the API process; turn it off to run
    # collectors only by hand. Files wait in collect_dir (default: data_dir/collect), are kept for
    # collect_keep_days after they were read, and may be this large, unpacked.
    collect_scheduler: bool = True
    collect_poll_seconds: int = Field(default=30, ge=5)
    collect_dir: Path | None = None
    collect_keep_days: int = Field(default=7, ge=0)
    collect_max_file_bytes: int = Field(default=100 * 1024 * 1024, gt=0)
    # Background workers (PLT-09): "inline" keeps the scheduler inside the API process (default
    # for single-process setups); "external" hands scheduled collectors and queued jobs to
    # `python -m trustgrid.worker`.
    worker_mode: Literal["inline", "external"] = "inline"
    worker_poll_seconds: float = Field(default=1.0, gt=0, le=60.0)
    worker_lease_seconds: int = Field(default=60, ge=5, le=3600)
    # Managed encrypted backups and automated restore checks (PLT-08).
    backup_dir: Path | None = None  # default: data_dir/backups
    backup_schedule_hours: int = Field(default=24, ge=0, le=8760)  # 0 disables automatic schedule
    backup_keep_count: int = Field(default=14, ge=1, le=365)
    backup_encrypt: bool = True
    backup_test_restore: bool = True
    # Monitoring & observability (PLT-12): optional Prometheus scrape bearer token and OTLP URL.
    metrics_token: SecretStr | None = None
    otel_exporter_url: str | None = None
    otel_service_name: str = Field(default="trustgrid-api", min_length=1, max_length=64)
    # Raw log object storage archival (PLT-15).
    raw_log_archive_enabled: bool = False
    raw_log_backend: Literal["local", "s3"] = "local"
    raw_log_encrypt: bool = True
    s3_endpoint_url: str | None = None
    s3_bucket: str | None = None
    s3_region: str = "us-east-1"
    s3_access_key_id: str | None = None
    s3_secret_access_key: SecretStr | None = None
    s3_prefix: str = "trustgrid"
    # High-volume event store (TEL-18): "sql" (PostgreSQL/SQLite) or "clickhouse".
    event_store: Literal["sql", "clickhouse"] = "sql"
    clickhouse_url: str | None = None
    clickhouse_database: str = "trustgrid"
    clickhouse_user: str = "trustgrid_app"
    clickhouse_password: SecretStr | None = None
    clickhouse_app_role: str = "trustgrid_app"
    # Streaming queue & cluster mode (PLT-16): "db" (background_jobs) or "kafka" (Redpanda/Kafka).
    queue_backend: Literal["db", "kafka"] = "db"
    kafka_rest_url: str | None = None
    kafka_topic_prefix: str = Field(default="trustgrid", min_length=1, max_length=64)
    kafka_consumer_group: str = Field(default="trustgrid-workers", min_length=1, max_length=64)
    kafka_auth_token: SecretStr | None = None
    kafka_max_retries: int = Field(default=3, ge=1, le=20)
    quarantine_max_rows: int = Field(default=50_000, ge=0)
    import_max_rows: int = Field(default=200_000, gt=0)
    import_max_columns: int = Field(default=100, gt=0)
    import_max_cell_chars: int = Field(default=4096, gt=0)
    import_max_errors_kept: int = Field(default=1000, ge=0)
    allow_external_calls: bool = False
    real_data_mode: bool = False
    sanctioned_sources: Annotated[list[str], NoDecode] = []
    # Response (RSP-01 to RSP-04). dry_run: nothing is ever changed. approval: every run waits for a
    # person. auto: an automatic playbook may start by itself, inside the limits below.
    action_mode: Literal["dry_run", "approval", "auto"] = "dry_run"
    # Accounts no automatic run may touch, on top of the break-glass accounts.
    protected_accounts: Annotated[list[str], NoDecode] = []
    max_affected: int = Field(default=50, ge=1)  # more than this is blocked in automatic runs
    max_actions_per_hour: int = Field(default=100, ge=1)  # per organization, automatic runs
    second_person: bool = False  # nobody approves a playbook run they asked for themselves
    playbooks_dir: Path | None = None  # your own playbooks (default: data_dir/playbooks)
    verification_minutes: int = Field(default=60, ge=5, le=1440)
    enable_live_actions: bool = False  # real systems (RSP-10); needs allow_external_calls too
    # Requests one address may make each second before it gets 429 (PLT-05). 0 switches it off.
    # Unset: 50, and off in tests.
    rate_limit_per_second: int | None = Field(default=None, ge=0, le=100_000)
    # Single sign-on through OpenID Connect (FND-16). Off unless issuer, client id and secret are
    # set and external calls are allowed. A group that is not in the map gives no access.
    sso_issuer: str | None = None
    sso_client_id: str | None = None
    sso_client_secret: SecretStr | None = None
    sso_redirect_uri: str = "http://localhost:5173/sso/callback"
    sso_label: str = Field(default="Sign in with single sign-on", max_length=60)
    sso_groups_claim: str = Field(default="groups", min_length=1, max_length=64)
    sso_role_map: Annotated[dict[str, str], NoDecode] = {}  # "TG Admins=admin,SOC=analyst"
    # The provider is asked again after this long, so that a lost group ends access.
    sso_session_hours: int = Field(default=12, gt=0, le=720)
    sso_enforced: bool = False  # passwords then work only for sso_local_admins
    sso_local_admins: Annotated[list[str], NoDecode] = []
    # Passkeys / FIDO2 WebAuthn (FND-23).
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "TRUSTGRID"
    webauthn_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]
    webauthn_challenge_seconds: int = Field(default=300, ge=30, le=900)
    allowed_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]

    @field_validator("jwt_secret")
    @classmethod
    def _secret_is_long_enough(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < MIN_SECRET_LENGTH:
            raise ValueError(f"must be at least {MIN_SECRET_LENGTH} characters")
        return value

    @field_validator("mfa_encryption_key")
    @classmethod
    def _key_is_a_fernet_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        try:
            raw = base64.urlsafe_b64decode(value.get_secret_value().encode())
        except ValueError:
            raw = b""
        if len(raw) != 32:
            raise ValueError("mfa_encryption_key must be a 32-byte URL-safe base64 key")
        return value

    @field_validator("require_mfa_for", mode="before")
    @classmethod
    def _split_roles(cls, value: object) -> object:
        if isinstance(value, str):
            return [part for part in value.split(",") if part.strip()]
        return value

    @field_validator("require_mfa_for")
    @classmethod
    def _roles_are_known(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        known = {role.value for role in Role}
        roles: list[str] = []
        for item in value:
            name = item.strip().lower()
            if name not in known:
                raise ValueError(
                    f"require_mfa_for has an unknown role (one of: {', '.join(sorted(known))})"
                )
            if name not in roles:
                roles.append(name)
        return roles

    @field_validator("kms_previous_keys", mode="before")
    @classmethod
    def _split_previous_keys(cls, value: object) -> object:
        if isinstance(value, str):
            return [SecretStr(part.strip()) for part in value.split(",") if part.strip()]
        return value

    @model_validator(mode="after")
    def _production_needs_a_key(self) -> "Settings":
        if self.env == "prod" and self.kms_provider == "local" and self.mfa_encryption_key is None:
            raise ValueError("mfa_encryption_key is required in production")
        if (
            self.env == "prod"
            and self.kms_vault_url
            and not self.kms_vault_url.startswith("https://")
        ):
            raise ValueError("kms_vault_url must start with https:// in production")
        return self

    @property
    def mfa_required_roles(self) -> frozenset[Role]:
        """The roles that must have MFA turned on."""
        if self.require_mfa_for is not None:
            return frozenset(Role(name) for name in self.require_mfa_for)
        return frozenset({Role.ADMIN, Role.ENTERPRISE}) if self.env == "prod" else frozenset()

    @field_validator("real_data_mode")
    @classmethod
    def _real_data_stays_local(cls, value: bool, info: ValidationInfo) -> bool:
        """Real-data mode only starts in a configuration that keeps data on this machine."""
        if not value:
            return value
        if info.data.get("allow_external_calls"):
            raise ValueError(
                "real-data mode does not allow external calls (turn off ALLOW_EXTERNAL_CALLS)"
            )
        url = make_url(info.data.get("db_url", DEFAULT_DB_URL))
        backend = url.get_backend_name()
        if backend == "sqlite":
            if url.database in (None, "", ":memory:"):
                raise ValueError("real-data mode needs a local database file")
            data_dir = Path(info.data.get("data_dir", "./data")).resolve()
            if not Path(str(url.database)).resolve().is_relative_to(data_dir):
                raise ValueError(
                    "real-data mode needs the database file inside the data directory (DATA_DIR)"
                )
            return value
        if backend == "postgresql":
            local_hosts = {None, "", "localhost", "127.0.0.1", "::1"}
            query_host = url.query.get("host")
            host_is_local = url.host in local_hosts or (
                isinstance(url.host, str) and url.host.startswith("/")
            )
            qhost_is_local = query_host is None or (
                isinstance(query_host, str)
                and (query_host in local_hosts or query_host.startswith("/"))
            )
            if not (host_is_local and qhost_is_local) or not url.database:
                raise ValueError("real-data mode needs a local database (localhost or Unix socket)")
            return value
        raise ValueError("real-data mode needs a local SQLite file or local PostgreSQL database")

    @field_validator("sanctioned_sources", mode="before")
    @classmethod
    def _split_sources(cls, value: object) -> object:
        if isinstance(value, str):
            return [part for part in value.split(",") if part.strip()]
        return value

    @field_validator("sanctioned_sources")
    @classmethod
    def _sanctioned_sources_are_tags(cls, value: list[str]) -> list[str]:
        """Lower-case source tags with the same shape the importer accepts, without repeats."""
        tags: list[str] = []
        for item in value:
            tag = item.strip().lower()
            if not SOURCE_TAG.fullmatch(tag):
                raise ValueError(f"sanctioned source {item!r} is not a valid source tag")
            if tag not in tags:
                tags.append(tag)
        return tags

    @field_validator("risk_weights", mode="before")
    @classmethod
    def _parse_risk_weights(cls, value: object) -> object:
        """`mfa=40,stale=10`: a share of risk in percent per check (IDN-11). Anything unclear
        stops the app at start, because a typo would otherwise change every score quietly."""
        if not isinstance(value, str):
            return value
        weights: dict[str, int] = {}
        for part in (p for p in value.split(",") if p.strip()):
            name, sep, number = part.partition("=")
            name = name.strip().lower()
            if not sep or not number.strip().lstrip("-").isdigit():
                raise ValueError(f"risk weight {part.strip()!r} must look like name=number")
            if name in weights:
                raise ValueError(f"risk weight {name!r} is given twice")
            weights[name] = int(number)
        return weights

    @field_validator("risk_weights")
    @classmethod
    def _risk_weights_are_known_and_in_range(cls, value: dict[str, int]) -> dict[str, int]:
        for name, weight in value.items():
            if name not in CATEGORIES:
                raise ValueError(
                    f"no such risk weight {name!r} (use one of {', '.join(CATEGORIES)})"
                )
            if not 0 <= weight <= 100:
                raise ValueError(f"the risk weight of {name} must be between 0 and 100")
        return value

    @field_validator(
        "admin_roles",
        "break_glass_accounts",
        "protected_accounts",
        "generic_names",
        "escalation_permissions",
        "sso_local_admins",
        mode="before",
    )
    @classmethod
    def _split_names(cls, value: object) -> object:
        if isinstance(value, str):
            return [part for part in value.split(",") if part.strip()]
        return value

    @field_validator(
        "admin_roles",
        "break_glass_accounts",
        "protected_accounts",
        "generic_names",
        "escalation_permissions",
        "sso_local_admins",
    )
    @classmethod
    def _names_are_lower_case_and_short(cls, value: list[str]) -> list[str]:
        """Whole names compared in lower case, without blanks or repeats. A name with a comma
        cannot be listed here (the list is comma-separated)."""
        names: list[str] = []
        for item in value:
            name = item.strip().lower()
            if not name:
                continue
            if len(name) > 255:
                raise ValueError("a name in this list is longer than 255 characters")
            if name not in names:
                names.append(name)
        return names

    @field_validator("sso_role_map", mode="before")
    @classmethod
    def _parse_role_map(cls, value: object) -> object:
        """`TG Admins=admin,SOC=analyst`. The last = splits, so a group name may contain one."""
        if not isinstance(value, str):
            return value
        roles: dict[str, str] = {}
        for part in (p for p in value.split(",") if p.strip()):
            group, sep, role = part.rpartition("=")
            group = group.strip()
            if not sep or not group or group in roles:
                raise ValueError("sso_role_map must look like group=role, each group once")
            roles[group] = role.strip().lower()
        return roles

    @field_validator("sso_role_map")
    @classmethod
    def _sso_gives_staff_roles_only(cls, value: dict[str, str]) -> dict[str, str]:
        """An enterprise administrator or customer belongs to one organization, which a group
        does not tell."""
        allowed = {Role.ADMIN.value, Role.ANALYST.value, Role.VIEWER.value, Role.AUDITOR.value}
        if not set(value.values()) <= allowed:
            raise ValueError(f"sso_role_map may only give: {', '.join(sorted(allowed))}")
        return value

    @model_validator(mode="after")
    def _sso_uses_https(self) -> "Settings":
        if self.sso_issuer and not self.sso_issuer.startswith("https://"):
            raise ValueError("sso_issuer must start with https://")
        back = self.sso_redirect_uri
        if self.env == "prod" and self.sso_enabled and not back.startswith("https://"):
            raise ValueError("sso_redirect_uri must start with https:// in production")
        return self

    @model_validator(mode="after")
    def _enforced_sso_needs_a_way_in(self) -> "Settings":
        if self.sso_enforced and not (self.sso_enabled and self.sso_local_admins):
            raise ValueError(
                "sso_enforced needs single sign-on to be set up, allow_external_calls, and at "
                "least one address in sso_local_admins, or nobody could sign in"
            )
        return self

    @property
    def sso_enabled(self) -> bool:
        return bool(
            self.allow_external_calls
            and self.sso_issuer
            and self.sso_client_id
            and self.sso_client_secret
        )

    @property
    def requests_per_second(self) -> int:
        """The limit in force; 0 is none."""
        if self.rate_limit_per_second is not None:
            return self.rate_limit_per_second
        return 0 if self.env == "test" else 50

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _no_wildcard_origin(cls, value: list[str]) -> list[str]:
        if "*" in value:
            raise ValueError("a wildcard origin is not allowed")
        return value


def real_data_mode_requested() -> bool:
    """True if TRUSTGRID_REAL_DATA_MODE asks for real-data mode. Read straight from the
    environment so command line tools can check it without the full settings (no secret)."""
    return os.environ.get(ENV_PREFIX + "REAL_DATA_MODE", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def get_settings() -> Settings:
    """Load settings, failing fast with a message that names each bad variable.

    The message never includes the offending value, so a bad secret is not leaked.
    """
    try:
        return Settings()
    except ValidationError as error:
        problems = []
        for item in error.errors():
            name = ENV_PREFIX + str(item["loc"][0]).upper() if item["loc"] else ENV_PREFIX
            reason = "is required" if item["type"] == "missing" else str(item["msg"])
            problems.append(f"{name} {reason}")
        raise ConfigError("Invalid configuration: " + "; ".join(problems)) from None
