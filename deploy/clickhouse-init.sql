-- TRUSTGRID ClickHouse Event Store Initialization & Tenant Row Policy (TEL-18)
-- Mounted into ClickHouse /docker-entrypoint-initdb.d/ in the `scale` Compose profile.

CREATE DATABASE IF NOT EXISTS trustgrid;

CREATE TABLE IF NOT EXISTS trustgrid.events (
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
SETTINGS index_granularity = 8192;

-- Database-enforced per-tenant isolation inside ClickHouse (PostgreSQL RLS does not reach here).
-- Fails closed: if SQL_trustgrid_org is unset or empty, zero rows are visible.
CREATE ROLE IF NOT EXISTS trustgrid_app;
GRANT SELECT, INSERT, ALTER DELETE ON trustgrid.events TO trustgrid_app;

CREATE ROW POLICY OR REPLACE trustgrid_tenant_isolation ON trustgrid.events
FOR SELECT USING (
    getSetting('SQL_trustgrid_org') = '__all__'
    OR organization_id = getSetting('SQL_trustgrid_org')
)
TO trustgrid_app;
