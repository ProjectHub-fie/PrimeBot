-- Broadcast automation (EDITOR → RECEIVER → CONTROLLER → SENDER → TRACKING → REPORT)
--
-- Lives on the dedicated AUTOMATION_DATABASE_URL pool (falls back to
-- FALLBACK_DATABASE_URL then DATABASE_URL), next to the other feature pools, so
-- it can move to its own database without touching the main schema. The bot
-- self-creates exactly these tables on first use
-- (`server/automationDb.js` `ensureBroadcastTables()`), so this migration is for
-- managed deployments that run drizzle-kit instead of self-bootstrap.

CREATE TABLE IF NOT EXISTS broadcast_jobs (
    job_id          TEXT PRIMARY KEY,
    request_id      TEXT NOT NULL UNIQUE,
    idempotency_key TEXT UNIQUE,
    source          TEXT NOT NULL,
    scope           TEXT NOT NULL,
    cluster_role    TEXT,
    actor_id        TEXT,
    actor_tag       TEXT,
    title           TEXT,
    body            TEXT NOT NULL,
    color           TEXT,
    image_url       TEXT,
    status          TEXT NOT NULL DEFAULT 'RECEIVED',
    total_targets   INTEGER NOT NULL DEFAULT 0,
    success_count   INTEGER NOT NULL DEFAULT 0,
    failed_count    INTEGER NOT NULL DEFAULT 0,
    skipped_count   INTEGER NOT NULL DEFAULT 0,
    pending_count   INTEGER NOT NULL DEFAULT 0,
    attempts_total  INTEGER NOT NULL DEFAULT 0,
    error           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ
);

-- One row per (job, guild): the UNIQUE constraint is the duplicate-delivery
-- guard, and `status` + `node_role` is the claim index the senders scan.
CREATE TABLE IF NOT EXISTS broadcast_targets (
    id              BIGSERIAL PRIMARY KEY,
    job_id          TEXT NOT NULL REFERENCES broadcast_jobs(job_id) ON DELETE CASCADE,
    guild_id        TEXT NOT NULL,
    node_role       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    attempts        INTEGER NOT NULL DEFAULT 0,
    error_category  TEXT,
    last_error      TEXT,
    channel_id      TEXT,
    message_id      TEXT,
    last_attempt_at TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ,
    delivered_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (job_id, guild_id)
);

-- Append-only attempt history: every retry and every permanent failure is
-- auditable after the fact, which is what makes the final report defensible.
CREATE TABLE IF NOT EXISTS broadcast_delivery_logs (
    id             BIGSERIAL PRIMARY KEY,
    job_id         TEXT NOT NULL,
    guild_id       TEXT,
    node_role      TEXT,
    attempt        INTEGER,
    status         TEXT,
    error_category TEXT,
    error          TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS broadcast_node_status (
    node_role      TEXT PRIMARY KEY,
    node_name      TEXT,
    pid            INTEGER,
    version        TEXT,
    shard_ids      JSONB,
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS broadcast_job_locks (
    job_id     TEXT PRIMARY KEY,
    owner      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS broadcast_targets_claim_idx
    ON broadcast_targets (node_role, status, next_attempt_at);
CREATE INDEX IF NOT EXISTS broadcast_targets_job_idx
    ON broadcast_targets (job_id, status);
CREATE INDEX IF NOT EXISTS broadcast_jobs_status_idx
    ON broadcast_jobs (status, created_at);
CREATE INDEX IF NOT EXISTS broadcast_logs_job_idx
    ON broadcast_delivery_logs (job_id, created_at);
