const { resolveDbUrl, resolveDbUrlSource } = require('./resolveDbUrl');
const { createPool } = require('./createPool');
const { once } = require('./schemaBootstrap');

/**
 * Shared automation database.
 *
 * Every automation feature (broadcast automation today) keeps its job ledger
 * here instead of on the main `DATABASE_URL` pool, so the three shard nodes and
 * the GitHub Actions workflow can coordinate through ONE durable record without
 * touching guild settings. Precedence is the standard feature-pool chain
 * (`AUTOMATION_DATABASE_URL` → `FALLBACK_DATABASE_URL` → `DATABASE_URL`), so a
 * single-database deployment needs no extra configuration.
 *
 * The workflow never connects to this database directly: it drives the
 * authenticated control API on a node, which is the safer of the two options
 * the brief allows ("secure coordination through the shared automation database
 * or an existing authenticated control API"). Nodes write the rows; the
 * workflow reads the results through the same API.
 */

const AUTOMATION_DATABASE_VAR = 'AUTOMATION_DATABASE_URL';

function resolveConnectionString() {
    return resolveDbUrl('AUTOMATION_DATABASE_URL');
}

const connectionString = resolveConnectionString();

if (!connectionString) {
    console.warn('⚠️ AUTOMATION_DATABASE_URL (or FALLBACK_DATABASE_URL/DATABASE_URL) not set — broadcast automation will have no database.');
}

const automationPool = createPool(connectionString, { label: 'AUTOMATION DB' });

/**
 * Job ledger. `broadcast_jobs.request_id` and `idempotency_key` are UNIQUE, so
 * a duplicated submit (double click, retried workflow step, replayed request)
 * resolves to the job that already exists instead of sending twice.
 *
 * `broadcast_targets` is the per-guild unit of work: the sender claims rows
 * with `FOR UPDATE SKIP LOCKED`, so two nodes can never deliver the same guild.
 */
const DDL = `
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
`;

/**
 * Self-create the broadcast tables once per process. A fresh database works
 * without migrations; `migrations/0044_broadcast_automation.sql` mirrors this
 * DDL for managed deployments.
 */
function ensureBroadcastTables() {
    if (!connectionString) {
        return Promise.reject(new Error('automation_database_unconfigured'));
    }
    return once('broadcast_automation_v1', () => automationPool.query(DDL));
}

/** True when a connection string resolved; queries are skipped entirely when not. */
function isConfigured() {
    return Boolean(connectionString);
}

function resolveAutomationSource() {
    return resolveDbUrlSource(AUTOMATION_DATABASE_VAR);
}

async function testAutomationConnection() {
    try {
        const client = await automationPool.connect();
        await client.query('SELECT NOW()');
        client.release();
        console.log('✅ Automation database connected successfully');
        return true;
    } catch (err) {
        console.error('❌ Automation database connection failed:', err.message);
        return false;
    }
}

module.exports = {
    automationPool,
    ensureBroadcastTables,
    isConfigured,
    resolveConnectionString,
    resolveAutomationSource,
    testAutomationConnection,
    AUTOMATION_DATABASE_VAR,
};
