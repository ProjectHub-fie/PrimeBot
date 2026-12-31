/**
 * Postgres shard store — the shared ownership registry.
 *
 * Lives on the SEASON pool (the same database as `bot_node_status` and the
 * dashboard session store), so active-active sharding needs **no new database**
 * and no extra service. Every node opens the same small table and the database
 * serialises the claims.
 *
 * The registry keeps the PREFERRED owner and the CURRENT owner separate:
 * a temporary failover assignment never overwrites `preferred_role`, so the
 * original node can reclaim its shards when it returns. `epoch` is a fencing
 * token that increments only when the owner changes; a node that sees a
 * different epoch (or a different owner) must stop processing that shard.
 */

const { seasonPool, seasonPoolDiagnostics } = require('../../server/seasonDb');
const { withDbRetry } = require('../dbRetry');

const DDL = [
    `CREATE TABLE IF NOT EXISTS bot_shard_assignment (
        shard_id INTEGER PRIMARY KEY,
        owner_role VARCHAR(20) NOT NULL,
        owner_node VARCHAR(255) NOT NULL,
        preferred_role VARCHAR(20),
        epoch BIGINT NOT NULL DEFAULT 1,
        assignment_reason VARCHAR(32) NOT NULL DEFAULT 'preferred',
        recovery_status VARCHAR(32),
        assigned_at TIMESTAMP NOT NULL DEFAULT NOW(),
        renewed_at TIMESTAMP NOT NULL DEFAULT NOW()
    )`,
    'CREATE INDEX IF NOT EXISTS bot_shard_assignment_owner_idx ON bot_shard_assignment (owner_role)',
    // Older deployments predate preferred/temporary ownership. ALTER is
    // idempotent and keeps the existing rows (preferred_role is backfilled from
    // the current owner so nothing is lost).
    'ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS preferred_role VARCHAR(20)',
    `ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS assignment_reason VARCHAR(32) DEFAULT 'preferred'`,
    'ALTER TABLE bot_shard_assignment ADD COLUMN IF NOT EXISTS recovery_status VARCHAR(32)',
    'UPDATE bot_shard_assignment SET preferred_role = owner_role WHERE preferred_role IS NULL',
    `CREATE TABLE IF NOT EXISTS bot_shard_events (
        id BIGSERIAL PRIMARY KEY,
        created_at TIMESTAMP NOT NULL DEFAULT NOW(),
        event_type VARCHAR(32) NOT NULL,
        shard_id INTEGER,
        from_role VARCHAR(20),
        to_role VARCHAR(20),
        reason VARCHAR(255),
        detail JSONB
    )`,
    'CREATE INDEX IF NOT EXISTS bot_shard_events_created_idx ON bot_shard_events (created_at DESC)',
    // Telemetry the status surfaces need. Added to the existing heartbeat table
    // so one row per node still describes the node completely.
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ids JSONB',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ready INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_total INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS started_at TIMESTAMP',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS cpu_pct NUMERIC',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS ram_mb INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS ram_total_mb INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS pid INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS version VARCHAR(32)',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_updated_at TIMESTAMP',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS stable_since TIMESTAMP',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS max_shards INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_count INTEGER',
];

let ready = null;

function ensureTables() {
    if (!ready) {
        ready = withDbRetry(async () => {
            for (const statement of DDL) {
                await seasonPool.query(statement);
            }
        }, { label: 'SEASON DB schema bootstrap' }).catch((err) => {
            ready = null; // retry on the next call
            throw err;
        });
    }
    return ready;
}

/**
 * `null` means "this node never published its shard list" (unknown), which is
 * NOT the same as `[]` ("this node explicitly serves no shards"). Ownership
 * decisions must tell the two apart.
 */
function toShardIds(value) {
    if (value == null) return null;
    if (Array.isArray(value)) return value.map(Number).filter(Number.isInteger);
    if (typeof value === 'string') {
        try {
            const parsed = JSON.parse(value);
            return Array.isArray(parsed) ? parsed.map(Number).filter(Number.isInteger) : [];
        } catch (_) {
            return [];
        }
    }
    return [];
}

function toNum(value) {
    if (value == null || value === '') return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

class PostgresShardStore {
    diagnostics() {
        return {
            database: seasonPoolDiagnostics(),
            retry: 'schema bootstrap retries on the next store operation after a failure',
        };
    }

    /**
     * Schema bootstrap on the instance, so callers have one contract. It is the
     * same memoised module-level DDL every other method already awaits, so an
     * extra call costs nothing after the first.
     */
    async ensureTables() {
        return ensureTables();
    }

    async listNodes() {
        await ensureTables();
        const { rows } = await withDbRetry(() => seasonPool.query(`
            SELECT role, node_name, shard_ids, pid, cpu_pct, ram_mb, ram_total_mb,
                   max_shards, shard_count,
                   EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms,
                   CASE WHEN stable_since IS NULL THEN NULL
                        ELSE EXTRACT(EPOCH FROM (NOW() - stable_since)) * 1000 END AS stable_age_ms
            FROM bot_node_status
        `), { label: 'shard store listNodes' });
        return (rows || []).map(row => {
            const shardIds = toShardIds(row.shard_ids);
            return {
                role: String(row.role).toLowerCase(),
                nodeName: row.node_name,
                shardIds,
                // The heartbeat table is keyed by ROLE, so `pid` is what tells this
                // process apart from a peer that thinks it has the same role.
                pid: row.pid == null ? null : Number(row.pid),
                ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
                stableSinceAgeMs: row.stable_age_ms == null ? null : Math.round(Number(row.stable_age_ms)),
                maxShards: toNum(row.max_shards),
                globalShardCount: toNum(row.shard_count),
                cpuPercent: toNum(row.cpu_pct),
                ramMB: toNum(row.ram_mb),
                ramTotalMB: toNum(row.ram_total_mb),
                shardCount: shardIds ? shardIds.length : null,
            };
        });
    }

    async listAssignments() {
        await ensureTables();
        const { rows } = await withDbRetry(() => seasonPool.query(`
            SELECT shard_id, owner_role, owner_node, preferred_role, epoch,
                   assignment_reason, recovery_status, assigned_at,
                   EXTRACT(EPOCH FROM (NOW() - renewed_at)) * 1000 AS age_ms
            FROM bot_shard_assignment
        `), { label: 'shard store listAssignments' });
        return (rows || []).map(row => ({
            shardId: Number(row.shard_id),
            ownerRole: String(row.owner_role).toLowerCase(),
            ownerNode: row.owner_node,
            preferredRole: row.preferred_role ? String(row.preferred_role).toLowerCase() : null,
            epoch: Number(row.epoch) || 0,
            assignmentReason: row.assignment_reason || null,
            recoveryStatus: row.recovery_status || null,
            assignedAt: row.assigned_at || null,
            ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
        }));
    }

    /**
     * Atomically claim one shard. Returns the claimed row (with its fencing
     * epoch) or null when a live peer still owns it. This atomic statement is
     * what makes duplicate ownership impossible.
     */
    async claim(shardId, { role, nodeName, preferredRole = null, reason = 'preferred', staleAfterMs }) {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            INSERT INTO bot_shard_assignment
                (shard_id, owner_role, owner_node, preferred_role, epoch, assignment_reason, recovery_status, assigned_at, renewed_at)
            VALUES ($1, $2, $3, $4, 1, $5, NULL, NOW(), NOW())
            ON CONFLICT (shard_id) DO UPDATE
               SET owner_role = EXCLUDED.owner_role,
                   owner_node = EXCLUDED.owner_node,
                   preferred_role = COALESCE(bot_shard_assignment.preferred_role, EXCLUDED.preferred_role),
                   -- Fencing epoch: only a change of owner bumps it.
                   epoch = CASE WHEN bot_shard_assignment.owner_role = EXCLUDED.owner_role
                                THEN bot_shard_assignment.epoch
                                ELSE bot_shard_assignment.epoch + 1 END,
                   assignment_reason = CASE WHEN bot_shard_assignment.owner_role = EXCLUDED.owner_role
                                            THEN bot_shard_assignment.assignment_reason
                                            ELSE EXCLUDED.assignment_reason END,
                   recovery_status = CASE WHEN bot_shard_assignment.owner_role = EXCLUDED.owner_role
                                          THEN bot_shard_assignment.recovery_status
                                          ELSE NULL END,
                   assigned_at = CASE WHEN bot_shard_assignment.owner_role = EXCLUDED.owner_role
                                      THEN bot_shard_assignment.assigned_at
                                      ELSE NOW() END,
                   renewed_at = NOW()
             WHERE bot_shard_assignment.owner_role = EXCLUDED.owner_role
                OR bot_shard_assignment.renewed_at < NOW() - ($6::int * INTERVAL '1 millisecond')
            RETURNING shard_id, owner_role, epoch
        `, [shardId, role, nodeName, preferredRole, reason, Math.max(0, Math.floor(staleAfterMs))]);
        const row = rows && rows[0];
        if (!row) return null;
        return {
            ok: true,
            shardId: Number(row.shard_id),
            ownerRole: String(row.owner_role).toLowerCase(),
            epoch: Number(row.epoch) || 0,
        };
    }

    async renew(shardIds, { role }) {
        if (!shardIds.length) return 0;
        await ensureTables();
        const { rowCount } = await seasonPool.query(`
            UPDATE bot_shard_assignment
               SET renewed_at = NOW()
             WHERE owner_role = $1 AND shard_id = ANY($2::int[])
        `, [role, shardIds]);
        return rowCount || 0;
    }

    async release(shardIds, { role }) {
        if (!shardIds.length) return 0;
        await ensureTables();
        // Keep the row so the fencing epoch survives a release/reclaim cycle.
        // An empty owner means "unowned"; the preferred owner is preserved.
        const { rowCount } = await seasonPool.query(`
            UPDATE bot_shard_assignment
               SET owner_role = '', owner_node = '', recovery_status = NULL,
                   renewed_at = NOW() - INTERVAL '1 day'
             WHERE owner_role = $1 AND shard_id = ANY($2::int[])
        `, [role, shardIds]);
        return rowCount || 0;
    }

    /**
     * Ask the current owner to hand a shard back. The preferred node sets this
     * on the row; the temporary owner sees it and releases the lease. Only the
     * preferred node can request, and only for a shard it does not own.
     */
    async requestHandover(shardId, { fromRole, toRole }) {
        await ensureTables();
        const { rowCount } = await seasonPool.query(`
            UPDATE bot_shard_assignment
               SET recovery_status = 'requested'
             WHERE shard_id = $1 AND owner_role = $2 AND owner_role <> $3
        `, [shardId, fromRole, toRole]);
        return (rowCount || 0) > 0;
    }

    async recordEvent({ type, shardId = null, fromRole = null, toRole = null, reason = null, detail = null }) {
        try {
            await ensureTables();
            await seasonPool.query(`
                INSERT INTO bot_shard_events (event_type, shard_id, from_role, to_role, reason, detail)
                VALUES ($1, $2, $3, $4, $5, $6)
            `, [type, shardId, fromRole, toRole, reason, detail ? JSON.stringify(detail) : null]);
        } catch (_) {
            // Events are diagnostics; they must never break ownership.
        }
    }

    async listEvents(limit = 50) {
        await ensureTables();
        const safeLimit = Math.max(1, Math.min(500, Number(limit) || 50));
        const { rows } = await withDbRetry(() => seasonPool.query(`
            SELECT event_type, shard_id, from_role, to_role, reason, detail, created_at
            FROM bot_shard_events
            ORDER BY created_at DESC
            LIMIT $1
        `, [safeLimit]), { label: 'shard store listEvents' });
        return (rows || []).map(row => ({
            type: row.event_type,
            shardId: row.shard_id == null ? null : Number(row.shard_id),
            fromRole: row.from_role ? String(row.from_role).toLowerCase() : null,
            toRole: row.to_role ? String(row.to_role).toLowerCase() : null,
            reason: row.reason || null,
            detail: row.detail || null,
            at: row.created_at || null,
        }));
    }
}

module.exports = { PostgresShardStore, ensureTables, toShardIds };
