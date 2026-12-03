-- 0038_add_integration_hub.sql
--
-- Integration Hub — official providers, custom APIs, webhooks and
-- owner-approved shell command templates.
--
-- The feature has its own pool (INTEGRATION_DATABASE_URL, falling back to
-- FALLBACK_DATABASE_URL/DATABASE_URL), so it can live in a separate
-- database/schema, but the tables are created here too for deployments that
-- run the migration runner. Everything is idempotent: the runtime
-- (server/integrationDb.js) self-creates the same objects, so this migration
-- is a convenience, never a hard requirement.
--
-- Security notes:
--   • integration_credentials / integration_secrets store AES-256-GCM
--     ciphertext only. There is no plaintext column.
--   • integration_events.dedupe_key is UNIQUE — the cross-node claim that makes
--     webhook delivery exactly-once.
--   • integration_command_executions is append-only (the app never updates or
--     deletes rows except via retention cleanup).

CREATE TABLE IF NOT EXISTS integrations (
    id          SERIAL PRIMARY KEY,
    guild_id    VARCHAR(50),
    kind        VARCHAR(20) NOT NULL DEFAULT 'custom',
    provider    VARCHAR(40),
    name        VARCHAR(120) NOT NULL,
    base_url    TEXT,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    config      JSONB NOT NULL DEFAULT '{}',
    created_by  VARCHAR(50),
    created_at  TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMP NOT NULL DEFAULT NOW()
);
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS provider VARCHAR(40);
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS config JSONB NOT NULL DEFAULT '{}';
CREATE UNIQUE INDEX IF NOT EXISTS integrations_guild_name_uniq ON integrations (guild_id, name);
CREATE INDEX IF NOT EXISTS integrations_guild_idx ON integrations (guild_id, created_at DESC);

CREATE TABLE IF NOT EXISTS integration_credentials (
    id                SERIAL PRIMARY KEY,
    integration_id    INTEGER NOT NULL,
    guild_id          VARCHAR(50),
    name              VARCHAR(80) NOT NULL,
    secret_ciphertext TEXT NOT NULL,
    mask              VARCHAR(120) NOT NULL DEFAULT '••••',
    created_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS integration_credentials_uniq ON integration_credentials (integration_id, name);

CREATE TABLE IF NOT EXISTS integration_endpoints (
    id              SERIAL PRIMARY KEY,
    integration_id  INTEGER NOT NULL,
    guild_id        VARCHAR(50),
    name            VARCHAR(120) NOT NULL,
    method          VARCHAR(10) NOT NULL DEFAULT 'GET',
    path            TEXT NOT NULL DEFAULT '',
    headers         JSONB NOT NULL DEFAULT '{}',
    query           JSONB NOT NULL DEFAULT '{}',
    body            TEXT,
    auth_type       VARCHAR(20) NOT NULL DEFAULT 'inherit',
    timeout_ms      INTEGER,
    expected_format VARCHAR(10) NOT NULL DEFAULT 'json',
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS integration_endpoints_integration_idx ON integration_endpoints (integration_id, created_at DESC);

CREATE TABLE IF NOT EXISTS integration_permissions (
    guild_id   VARCHAR(50) NOT NULL,
    permission VARCHAR(40) NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (guild_id, permission)
);

CREATE TABLE IF NOT EXISTS integration_webhooks (
    id                SERIAL PRIMARY KEY,
    guild_id          VARCHAR(50) NOT NULL,
    integration_id    INTEGER,
    direction         VARCHAR(10) NOT NULL,
    name              VARCHAR(120) NOT NULL,
    event_type        VARCHAR(60),
    url               TEXT,
    token             VARCHAR(80),
    secret_ciphertext TEXT,
    mask              VARCHAR(120),
    headers           JSONB NOT NULL DEFAULT '{}',
    template          JSONB NOT NULL DEFAULT '{}',
    action            VARCHAR(30) NOT NULL DEFAULT 'store',
    channel_id        VARCHAR(50),
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP NOT NULL DEFAULT NOW()
);
ALTER TABLE integration_webhooks ADD COLUMN IF NOT EXISTS action VARCHAR(30) NOT NULL DEFAULT 'store';
ALTER TABLE integration_webhooks ADD COLUMN IF NOT EXISTS channel_id VARCHAR(50);
CREATE UNIQUE INDEX IF NOT EXISTS integration_webhooks_token_uniq ON integration_webhooks (token);
CREATE INDEX IF NOT EXISTS integration_webhooks_guild_idx ON integration_webhooks (guild_id, direction);

CREATE TABLE IF NOT EXISTS integration_events (
    id           SERIAL PRIMARY KEY,
    guild_id     VARCHAR(50),
    direction    VARCHAR(10) NOT NULL DEFAULT 'outgoing',
    event_type   VARCHAR(60) NOT NULL,
    webhook_id   INTEGER,
    dedupe_key   VARCHAR(200) NOT NULL,
    payload      JSONB NOT NULL DEFAULT '{}',
    status       VARCHAR(20) NOT NULL DEFAULT 'pending',
    attempts     INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT,
    created_at   TIMESTAMP NOT NULL DEFAULT NOW(),
    processed_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS integration_events_dedupe_uniq ON integration_events (dedupe_key);
CREATE INDEX IF NOT EXISTS integration_events_guild_idx ON integration_events (guild_id, created_at DESC);

CREATE TABLE IF NOT EXISTS integration_logs (
    id             SERIAL PRIMARY KEY,
    guild_id       VARCHAR(50),
    integration_id INTEGER,
    kind           VARCHAR(30) NOT NULL DEFAULT 'request',
    level          VARCHAR(10) NOT NULL DEFAULT 'info',
    message        TEXT NOT NULL,
    detail         JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS integration_logs_guild_idx ON integration_logs (guild_id, created_at DESC);

CREATE TABLE IF NOT EXISTS integration_usage (
    guild_id           VARCHAR(50) NOT NULL,
    day                DATE NOT NULL,
    requests           INTEGER NOT NULL DEFAULT 0,
    executions         INTEGER NOT NULL DEFAULT 0,
    webhook_deliveries INTEGER NOT NULL DEFAULT 0,
    errors             INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (guild_id, day)
);

CREATE TABLE IF NOT EXISTS integration_secrets (
    id                SERIAL PRIMARY KEY,
    guild_id          VARCHAR(50),
    name              VARCHAR(80) NOT NULL,
    secret_ciphertext TEXT NOT NULL,
    mask              VARCHAR(120) NOT NULL DEFAULT '••••',
    created_at        TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS integration_secrets_uniq ON integration_secrets (guild_id, name);

CREATE TABLE IF NOT EXISTS integration_command_templates (
    id               SERIAL PRIMARY KEY,
    name             VARCHAR(80) NOT NULL,
    description      TEXT,
    executable       TEXT NOT NULL,
    args             JSONB NOT NULL DEFAULT '[]',
    allowed_args     JSONB NOT NULL DEFAULT '[]',
    allowed_guilds   JSONB NOT NULL DEFAULT '[]',
    max_timeout_ms   INTEGER NOT NULL DEFAULT 10000,
    max_output_bytes INTEGER NOT NULL DEFAULT 65536,
    environment      VARCHAR(40) NOT NULL DEFAULT 'restricted',
    permission_level VARCHAR(20) NOT NULL DEFAULT 'owner',
    sensitive        BOOLEAN NOT NULL DEFAULT true,
    enabled          BOOLEAN NOT NULL DEFAULT false,
    created_by       VARCHAR(50),
    created_at       TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMP NOT NULL DEFAULT NOW()
);
ALTER TABLE integration_command_templates ADD COLUMN IF NOT EXISTS allowed_guilds JSONB NOT NULL DEFAULT '[]';
ALTER TABLE integration_command_templates ADD COLUMN IF NOT EXISTS sensitive BOOLEAN NOT NULL DEFAULT true;
CREATE UNIQUE INDEX IF NOT EXISTS integration_command_templates_name_uniq ON integration_command_templates (name);

CREATE TABLE IF NOT EXISTS integration_command_executions (
    id            SERIAL PRIMARY KEY,
    guild_id      VARCHAR(50) NOT NULL,
    template_id   INTEGER NOT NULL,
    template_name VARCHAR(80) NOT NULL,
    actor_id      VARCHAR(50),
    actor_name    VARCHAR(120),
    args          JSONB NOT NULL DEFAULT '{}',
    status        VARCHAR(20) NOT NULL DEFAULT 'running',
    exit_code     INTEGER,
    stdout        TEXT,
    stderr        TEXT,
    duration_ms   INTEGER,
    created_at    TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS integration_command_executions_guild_idx ON integration_command_executions (guild_id, created_at DESC);
CREATE INDEX IF NOT EXISTS integration_command_executions_created_idx ON integration_command_executions (created_at);

CREATE TABLE IF NOT EXISTS integration_settings (
    key        VARCHAR(60) PRIMARY KEY,
    value      JSONB NOT NULL DEFAULT 'null',
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS integration_rate_limits (
    guild_id     VARCHAR(50) NOT NULL,
    bucket       VARCHAR(40) NOT NULL,
    window_start TIMESTAMP NOT NULL,
    count        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (guild_id, bucket, window_start)
);
CREATE INDEX IF NOT EXISTS integration_rate_limits_window_idx ON integration_rate_limits (window_start);
