/**
 * Background-job coordination for the active-active fleet.
 *
 * Three kinds of work exist:
 *
 *   per-shard   — run only on the node that owns the guild's shard. Use
 *                 `isGuildOwnedBy(client, guildId)` before acting.
 *   singleton   — must run once fleet-wide (status worker, giveaways sweep,
 *                 scheduled broadcasts). Use `runGlobalJob(name, fn)`: an
 *                 atomic lease in the shared season database elects exactly
 *                 one runner, and a crashed holder's lease expires.
 *   idempotent  — already safe via database transactions + idempotency keys
 *                 (economy ledger, daily claims, counting writes). No change
 *                 needed; do not replace those with in-memory checks.
 *
 * The lease lives next to `bot_node_status` on the SEASON pool, so no new
 * database is introduced.
 */

const { seasonPool } = require('../../server/seasonDb');

const DDL = `
    CREATE TABLE IF NOT EXISTS bot_global_job_lock (
        job_name VARCHAR(120) PRIMARY KEY,
        owner VARCHAR(255) NOT NULL,
        expires_at TIMESTAMP NOT NULL,
        updated_at TIMESTAMP NOT NULL DEFAULT NOW()
    )
`;

let ready = null;
function ensureTable() {
    if (!ready) {
        ready = seasonPool.query(DDL).catch((err) => { ready = null; throw err; });
    }
    return ready;
}

/**
 * Try to become the single runner of `jobName` for `ttlMs`.
 * @returns {Promise<boolean>} true when this owner holds the lease.
 */
async function acquireGlobalJob(jobName, { owner, ttlMs = 60000 } = {}) {
    if (!jobName || !owner) return false;
    await ensureTable();
    const safeTtl = Math.max(1000, Math.min(3600000, Number(ttlMs) || 60000));
    const { rows } = await seasonPool.query(`
        INSERT INTO bot_global_job_lock (job_name, owner, expires_at, updated_at)
        VALUES ($1, $2, NOW() + ($3::int * INTERVAL '1 millisecond'), NOW())
        ON CONFLICT (job_name) DO UPDATE
           SET owner = EXCLUDED.owner,
               expires_at = EXCLUDED.expires_at,
               updated_at = NOW()
         WHERE bot_global_job_lock.expires_at < NOW()
            OR bot_global_job_lock.owner = EXCLUDED.owner
        RETURNING job_name
    `, [jobName, owner, safeTtl]);
    return (rows || []).length > 0;
}

async function releaseGlobalJob(jobName, { owner } = {}) {
    if (!jobName || !owner) return false;
    await ensureTable();
    const { rowCount } = await seasonPool.query(`
        DELETE FROM bot_global_job_lock WHERE job_name = $1 AND owner = $2
    `, [jobName, owner]);
    return (rowCount || 0) > 0;
}

/**
 * Run `fn` only when this node wins the singleton lease. Returns
 * `{ ran: false }` when another node is the current runner.
 */
async function runGlobalJob(jobName, { owner, ttlMs = 60000 } = {}, fn) {
    let acquired;
    try {
        acquired = await acquireGlobalJob(jobName, { owner, ttlMs });
    } catch (err) {
        return { ran: false, error: err.message };
    }
    if (!acquired) return { ran: false };
    try {
        const result = await fn();
        return { ran: true, result };
    } finally {
        // The lease is short-lived by design; releasing lets a peer take over
        // immediately after this run instead of waiting for the TTL.
        await releaseGlobalJob(jobName, { owner }).catch(() => {});
    }
}

/** Discord's shard id for a guild: (guild_id >> 22) % shard_count. */
function guildShardId(guildId, shardCount) {
    const count = Number(shardCount) || 0;
    if (count <= 0) return null;
    try {
        return Number((BigInt(String(guildId)) >> 22n) % BigInt(count));
    } catch (_) {
        return null;
    }
}

/**
 * True when this process owns the guild's shard. In a single-process
 * deployment (no shard collection / no SHARD_COUNT) it always returns true, so
 * existing behaviour is unchanged.
 */
function isGuildOwnedBy(client, guildId, shardCount = null) {
    const total = Number(shardCount) || Number(process.env.SHARD_COUNT) || 0;
    const collection = client && client.ws && client.ws.shards ? client.ws.shards : null;
    if (!total || !collection || typeof collection.has !== 'function') return true;
    const shardId = guildShardId(guildId, total);
    if (shardId == null) return true;
    return collection.has(shardId);
}

module.exports = {
    ensureTable,
    acquireGlobalJob,
    releaseGlobalJob,
    runGlobalJob,
    guildShardId,
    isGuildOwnedBy,
};
