/**
 * Postgres shard store — the shared coordination layer for dynamic allocation.
 *
 * Lives on the SEASON pool (the same database as `bot_node_status` and the
 * dashboard session store), so dynamic sharding needs **no new database** and
 * no extra service. Every decision is a single atomic statement, which is what
 * makes three small hosts a safe control plane:
 *
 *  - `bot_shard_assignment`  who owns a shard right now + its fencing epoch
 *  - `bot_shard_transfer`    an in-flight handoff (two-phase: source releases,
 *                            then the target claims)
 *  - `bot_cluster_lock`      one allocator operation at a time across the fleet
 *  - `bot_cluster_state`     what each process reports about itself
 *  - `bot_shard_operation`   append-only, deduped operation log
 *
 * `bot_node_status` (written by utils/nodeFailover.js) remains the liveness
 * signal. Nothing here reads `process.env.DATABASE_URL` directly: the season
 * pool already resolves SEASON_DATABASE_URL → FALLBACK_DATABASE_URL →
 * DATABASE_URL.
 */

const { seasonPool } = require('../../server/seasonDb');

const DDL = [
    // Liveness table (normally created by nodeFailover; created here too so a
    // dashboard-only or fresh deployment cannot fail on the ALTERs below).
    `CREATE TABLE IF NOT EXISTS bot_node_status (
        role VARCHAR(20) PRIMARY KEY,
        node_name VARCHAR(255) NOT NULL,
        last_heartbeat TIMESTAMP NOT NULL DEFAULT NOW(),
        active BOOLEAN NOT NULL DEFAULT false
    )`,
    `CREATE TABLE IF NOT EXISTS bot_shard_assignment (
        shard_id INTEGER PRIMARY KEY,
        owner_role VARCHAR(20) NOT NULL,
        owner_node VARCHAR(255) NOT NULL,
        epoch BIGINT NOT NULL DEFAULT 1,
        assigned_at TIMESTAMP NOT NULL DEFAULT NOW(),
        renewed_at TIMESTAMP NOT NULL DEFAULT NOW()
    )`,
    'CREATE INDEX IF NOT EXISTS bot_shard_assignment_owner_idx ON bot_shard_assignment (owner_role)',
    `CREATE TABLE IF NOT EXISTS bot_shard_transfer (
        shard_id INTEGER PRIMARY KEY,
        from_role VARCHAR(20),
        to_role VARCHAR(20) NOT NULL,
        epoch BIGINT NOT NULL,
        phase VARCHAR(24) NOT NULL,
        reason VARCHAR(64),
        created_at TIMESTAMP NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMP NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS bot_cluster_lock (
        lock_key VARCHAR(32) PRIMARY KEY,
        owner_role VARCHAR(20) NOT NULL,
        operation_id VARCHAR(200),
        acquired_at TIMESTAMP NOT NULL DEFAULT NOW(),
        expires_at TIMESTAMP NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS bot_cluster_state (
        role VARCHAR(20) PRIMARY KEY,
        node_name VARCHAR(255),
        cluster_state VARCHAR(16) NOT NULL DEFAULT 'OFFLINE',
        gateway_status VARCHAR(16),
        shard_ids JSONB,
        shard_ready INTEGER,
        shard_total INTEGER,
        guild_count INTEGER,
        cpu_pct NUMERIC,
        ram_mb INTEGER,
        ram_total_mb INTEGER,
        load_score NUMERIC,
        failure_count INTEGER NOT NULL DEFAULT 0,
        last_failure_at TIMESTAMP,
        recovered_at TIMESTAMP,
        ownership_epoch BIGINT,
        updated_at TIMESTAMP NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS bot_shard_operation (
        id BIGSERIAL PRIMARY KEY,
        operation_id VARCHAR(220) NOT NULL UNIQUE,
        event VARCHAR(48) NOT NULL,
        cluster VARCHAR(20),
        shard_id INTEGER,
        epoch BIGINT,
        detail JSONB,
        created_at TIMESTAMP NOT NULL DEFAULT NOW()
    )`,
    'CREATE INDEX IF NOT EXISTS bot_shard_operation_created_idx ON bot_shard_operation (created_at DESC)',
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
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS guild_count INTEGER',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS member_count BIGINT',
    'ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS heartbeat_interval_ms INTEGER',
];

let ready = null;

function ensureTables() {
    if (!ready) {
        ready = (async () => {
            for (const statement of DDL) {
                await seasonPool.query(statement);
            }
        })().catch((err) => {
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

function toInt(value) {
    const n = Number(value);
    return Number.isFinite(n) ? Math.round(n) : null;
}

/** Normalise an epoch map/array into `{ ids, epochs }` arrays for unnest(). */
function epochArrays(shardIds, epochs) {
    const ids = [];
    const values = [];
    for (const id of shardIds || []) {
        const shardId = Number(id);
        if (!Number.isInteger(shardId)) continue;
        let epoch;
        if (epochs && typeof epochs === 'object') epoch = epochs[shardId] != null ? Number(epochs[shardId]) : null;
        else if (epochs != null) epoch = Number(epochs);
        else epoch = null;
        ids.push(shardId);
        values.push(Number.isFinite(epoch) ? epoch : null);
    }
    return { ids, epochs: values };
}

class PostgresShardStore {
    async ensureTables() {
        return ensureTables();
    }

    async listNodes() {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            SELECT role, node_name, shard_ids, shard_ready, shard_total, guild_count, member_count,
                   cpu_pct, ram_mb, ram_total_mb, pid, heartbeat_interval_ms, active,
                   last_heartbeat,
                   EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms
            FROM bot_node_status
        `);
        return (rows || []).map(row => ({
            role: String(row.role).toLowerCase(),
            nodeName: row.node_name,
            shardIds: toShardIds(row.shard_ids),
            shardReady: toInt(row.shard_ready),
            shardTotal: toInt(row.shard_total),
            guildCount: toInt(row.guild_count),
            memberCount: toInt(row.member_count),
            cpuPercent: row.cpu_pct == null ? null : Number(row.cpu_pct),
            ramMB: toInt(row.ram_mb),
            ramTotalMB: toInt(row.ram_total_mb),
            heartbeatIntervalMs: toInt(row.heartbeat_interval_ms),
            active: row.active === true,
            lastHeartbeat: row.last_heartbeat,
            // The heartbeat table is keyed by ROLE, so `pid` is what tells this
            // process apart from a peer that thinks it has the same role.
            pid: row.pid == null ? null : Number(row.pid),
            ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
        }));
    }

    async listAssignments() {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            SELECT shard_id, owner_role, owner_node, epoch,
                   EXTRACT(EPOCH FROM (NOW() - renewed_at)) * 1000 AS age_ms
            FROM bot_shard_assignment
        `);
        return (rows || []).map(row => ({
            shardId: Number(row.shard_id),
            ownerRole: String(row.owner_role).toLowerCase(),
            ownerNode: row.owner_node,
            epoch: Number(row.epoch) || 0,
            ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
        }));
    }

    /**
     * Atomically claim one shard. Returns false when a live peer still owns it,
     * which is what makes duplicate ownership impossible.
     */
    async claim(shardId, { role, nodeName, staleAfterMs }) {
        const result = await this.claimWithEpoch(shardId, { role, nodeName, staleAfterMs });
        return result.ok;
    }

    /**
     * Claim with an explicit fencing generation (a planned handoff). The epoch
     * only ever increases, so a stale owner's later renew/release cannot match.
     * @returns {Promise<{ ok: boolean, epoch: number|null }>}
     */
    async claimWithEpoch(shardId, { role, nodeName, staleAfterMs, epoch = null }) {
        await ensureTables();
        const nextEpoch = Number.isFinite(Number(epoch)) && Number(epoch) > 0 ? Number(epoch) : 1;
        const { rows } = await seasonPool.query(`
            INSERT INTO bot_shard_assignment (shard_id, owner_role, owner_node, epoch, assigned_at, renewed_at)
            VALUES ($1, $2, $3, $4, NOW(), NOW())
            ON CONFLICT (shard_id) DO UPDATE
               SET owner_role = EXCLUDED.owner_role,
                   owner_node = EXCLUDED.owner_node,
                   -- Fencing epoch: only ever increases, and a change of owner
                   -- always bumps it past every generation it could have seen.
                   epoch = CASE WHEN bot_shard_assignment.owner_role = EXCLUDED.owner_role
                                THEN GREATEST(bot_shard_assignment.epoch, EXCLUDED.epoch)
                                ELSE GREATEST(bot_shard_assignment.epoch + 1, EXCLUDED.epoch) END,
                   assigned_at = CASE WHEN bot_shard_assignment.owner_role = EXCLUDED.owner_role
                                      THEN bot_shard_assignment.assigned_at
                                      ELSE NOW() END,
                   renewed_at = NOW()
             WHERE bot_shard_assignment.owner_role = EXCLUDED.owner_role
                OR bot_shard_assignment.renewed_at < NOW() - ($5::int * INTERVAL '1 millisecond')
            RETURNING epoch
        `, [shardId, role, nodeName, nextEpoch, Math.max(0, Math.floor(staleAfterMs))]);
        return rows.length ? { ok: true, epoch: Number(rows[0].epoch) } : { ok: false, epoch: null };
    }

    async renew(shardIds, { role }) {
        if (!shardIds || !shardIds.length) return;
        await ensureTables();
        await seasonPool.query(`
            UPDATE bot_shard_assignment
               SET renewed_at = NOW()
             WHERE owner_role = $1 AND shard_id = ANY($2::int[])
        `, [role, shardIds]);
    }

    /**
     * Renew with fencing. Returns the shards that are still ours at the epoch we
     * believe we hold; anything else has been reassigned and MUST be dropped.
     * @returns {Promise<{ renewed: number[], lost: number[] }>}
     */
    async renewWithEpoch(shardIds, { role, epochs }) {
        const requested = (shardIds || []).map(Number).filter(Number.isInteger);
        if (!requested.length) return { renewed: [], lost: [] };
        await ensureTables();
        const { ids, epochs: values } = epochArrays(requested, epochs);
        if (!ids.length) return { renewed: [], lost: requested };
        const { rows } = await seasonPool.query(`
            WITH input(shard_id, epoch) AS (
                SELECT * FROM unnest($2::int[], $3::bigint[])
            )
            UPDATE bot_shard_assignment a
               SET renewed_at = NOW()
              FROM input
             WHERE a.shard_id = input.shard_id
               AND a.owner_role = $1
               AND a.epoch = input.epoch
            RETURNING a.shard_id
        `, [role, ids, values]);
        const renewed = (rows || []).map(r => Number(r.shard_id));
        const renewedSet = new Set(renewed);
        return { renewed, lost: requested.filter(id => !renewedSet.has(id)) };
    }

    async release(shardIds, { role, epochs = null }) {
        if (!shardIds || !shardIds.length) return [];
        await ensureTables();
        const requested = shardIds.map(Number).filter(Number.isInteger);
        if (!requested.length) return [];
        if (epochs == null) {
            const { rows } = await seasonPool.query(`
                DELETE FROM bot_shard_assignment
                 WHERE owner_role = $1 AND shard_id = ANY($2::int[])
                RETURNING shard_id
            `, [role, requested]);
            return (rows || []).map(r => Number(r.shard_id));
        }
        const { ids, epochs: values } = epochArrays(requested, epochs);
        const { rows } = await seasonPool.query(`
            WITH input(shard_id, epoch) AS (
                SELECT * FROM unnest($2::int[], $3::bigint[])
            )
            DELETE FROM bot_shard_assignment a
             USING input
             WHERE a.shard_id = input.shard_id
               AND a.owner_role = $1
               AND a.epoch = input.epoch
            RETURNING a.shard_id
        `, [role, ids, values]);
        return (rows || []).map(r => Number(r.shard_id));
    }

    // ── cluster state ──────────────────────────────────────────────────────

    async listClusterStates() {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            SELECT role, node_name, cluster_state, gateway_status, shard_ids,
                   shard_ready, shard_total, guild_count, cpu_pct, ram_mb, ram_total_mb,
                   load_score, failure_count, last_failure_at, recovered_at, ownership_epoch,
                   updated_at
            FROM bot_cluster_state
        `).catch(() => ({ rows: [] }));
        return (rows || []).map(row => ({
            role: String(row.role).toLowerCase(),
            nodeName: row.node_name,
            state: row.cluster_state,
            gatewayStatus: row.gateway_status,
            shardIds: toShardIds(row.shard_ids),
            shardReady: toInt(row.shard_ready),
            shardTotal: toInt(row.shard_total),
            guildCount: toInt(row.guild_count),
            cpuPercent: row.cpu_pct == null ? null : Number(row.cpu_pct),
            ramMB: toInt(row.ram_mb),
            ramTotalMB: toInt(row.ram_total_mb),
            loadScore: row.load_score == null ? null : Number(row.load_score),
            failureCount: toInt(row.failure_count) || 0,
            lastFailureAt: row.last_failure_at,
            recoveredAt: row.recovered_at,
            ownershipEpoch: row.ownership_epoch == null ? null : Number(row.ownership_epoch),
            updatedAt: row.updated_at,
        }));
    }

    async upsertClusterState(state = {}) {
        await ensureTables();
        await seasonPool.query(`
            INSERT INTO bot_cluster_state (
                role, node_name, cluster_state, gateway_status, shard_ids, shard_ready,
                shard_total, guild_count, cpu_pct, ram_mb, ram_total_mb, load_score,
                failure_count, last_failure_at, recovered_at, ownership_epoch, updated_at
            ) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,NOW())
            ON CONFLICT (role) DO UPDATE SET
                node_name = EXCLUDED.node_name,
                cluster_state = EXCLUDED.cluster_state,
                gateway_status = EXCLUDED.gateway_status,
                shard_ids = EXCLUDED.shard_ids,
                shard_ready = EXCLUDED.shard_ready,
                shard_total = EXCLUDED.shard_total,
                guild_count = EXCLUDED.guild_count,
                cpu_pct = EXCLUDED.cpu_pct,
                ram_mb = EXCLUDED.ram_mb,
                ram_total_mb = EXCLUDED.ram_total_mb,
                load_score = EXCLUDED.load_score,
                failure_count = EXCLUDED.failure_count,
                last_failure_at = COALESCE(EXCLUDED.last_failure_at, bot_cluster_state.last_failure_at),
                recovered_at = COALESCE(EXCLUDED.recovered_at, bot_cluster_state.recovered_at),
                ownership_epoch = COALESCE(EXCLUDED.ownership_epoch, bot_cluster_state.ownership_epoch),
                updated_at = NOW()
        `, [
            state.role,
            state.nodeName || null,
            state.state || 'OFFLINE',
            state.gatewayStatus || null,
            JSON.stringify(state.shardIds || []),
            state.shardReady == null ? null : Number(state.shardReady),
            state.shardTotal == null ? null : Number(state.shardTotal),
            state.guildCount == null ? null : Number(state.guildCount),
            state.cpuPercent == null ? null : Number(state.cpuPercent),
            state.ramMB == null ? null : Number(state.ramMB),
            state.ramTotalMB == null ? null : Number(state.ramTotalMB),
            state.loadScore == null ? null : Number(state.loadScore),
            state.failureCount == null ? 0 : Number(state.failureCount),
            state.lastFailureAt || null,
            state.recoveredAt || null,
            state.ownershipEpoch == null ? null : Number(state.ownershipEpoch),
        ]);
    }

    // ── transfers ──────────────────────────────────────────────────────────

    async listTransfers() {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            SELECT shard_id, from_role, to_role, epoch, phase, reason, created_at, updated_at,
                   EXTRACT(EPOCH FROM (NOW() - created_at)) * 1000 AS age_ms
            FROM bot_shard_transfer
        `).catch(() => ({ rows: [] }));
        return (rows || []).map(row => ({
            shardId: Number(row.shard_id),
            fromRole: row.from_role ? String(row.from_role).toLowerCase() : null,
            toRole: String(row.to_role).toLowerCase(),
            epoch: Number(row.epoch) || 0,
            phase: row.phase,
            reason: row.reason || null,
            ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
        }));
    }

    async beginTransfer({ shardId, fromRole = null, toRole, epoch, reason = null }) {
        await ensureTables();
        await seasonPool.query(`
            INSERT INTO bot_shard_transfer (shard_id, from_role, to_role, epoch, phase, reason)
            VALUES ($1,$2,$3,$4,'PENDING_SOURCE_RELEASE',$5)
            ON CONFLICT (shard_id) DO UPDATE SET
                from_role = EXCLUDED.from_role,
                to_role = EXCLUDED.to_role,
                epoch = EXCLUDED.epoch,
                phase = 'PENDING_SOURCE_RELEASE',
                reason = EXCLUDED.reason,
                updated_at = NOW()
        `, [shardId, fromRole, toRole, Math.max(1, Number(epoch) || 1), reason]);
    }

    async setTransferPhase(shardId, phase) {
        await ensureTables();
        await seasonPool.query(
            'UPDATE bot_shard_transfer SET phase = $2, updated_at = NOW() WHERE shard_id = $1',
            [shardId, phase],
        );
    }

    async deleteTransfer(shardId) {
        await ensureTables();
        await seasonPool.query('DELETE FROM bot_shard_transfer WHERE shard_id = $1', [shardId]);
    }

    // ── operation lock ─────────────────────────────────────────────────────

    async acquireLock(lockKey, { role, operationId = null, ttlMs = 30000 }) {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            INSERT INTO bot_cluster_lock (lock_key, owner_role, operation_id, acquired_at, expires_at)
            VALUES ($1, $2, $3, NOW(), NOW() + ($4::int * INTERVAL '1 millisecond'))
            ON CONFLICT (lock_key) DO UPDATE SET
                owner_role = EXCLUDED.owner_role,
                operation_id = EXCLUDED.operation_id,
                acquired_at = NOW(),
                expires_at = EXCLUDED.expires_at
            WHERE bot_cluster_lock.owner_role = EXCLUDED.owner_role
               OR bot_cluster_lock.expires_at < NOW()
            RETURNING lock_key
        `, [lockKey, role, operationId, Math.max(1000, Math.floor(ttlMs))]);
        return rows.length > 0;
    }

    async releaseLock(lockKey, { role }) {
        await ensureTables();
        await seasonPool.query(
            'DELETE FROM bot_cluster_lock WHERE lock_key = $1 AND owner_role = $2',
            [lockKey, role],
        );
    }

    async listLocks() {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            SELECT lock_key, owner_role, operation_id, acquired_at, expires_at,
                   EXTRACT(EPOCH FROM (expires_at - NOW())) * 1000 AS ttl_ms
            FROM bot_cluster_lock
        `).catch(() => ({ rows: [] }));
        return (rows || []).map(row => ({
            lockKey: row.lock_key,
            ownerRole: String(row.owner_role).toLowerCase(),
            operationId: row.operation_id,
            ttlMs: row.ttl_ms == null ? null : Math.round(Number(row.ttl_ms)),
        }));
    }

    // ── operation log ──────────────────────────────────────────────────────

    async recordOperation({ operationId, event, cluster = null, shardId = null, epoch = null, detail = null }) {
        await ensureTables();
        await seasonPool.query(`
            INSERT INTO bot_shard_operation (operation_id, event, cluster, shard_id, epoch, detail)
            VALUES ($1,$2,$3,$4,$5,$6::jsonb)
            ON CONFLICT (operation_id) DO NOTHING
        `, [
            String(operationId).slice(0, 220),
            String(event).slice(0, 48),
            cluster,
            shardId == null ? null : Number(shardId),
            epoch == null ? null : Number(epoch),
            detail == null ? null : JSON.stringify(detail),
        ]).catch(() => { /* the log must never break an operation */ });
    }

    async listOperations({ limit = 50 } = {}) {
        await ensureTables();
        const { rows } = await seasonPool.query(`
            SELECT operation_id, event, cluster, shard_id, epoch, detail, created_at
            FROM bot_shard_operation
            ORDER BY created_at DESC
            LIMIT $1
        `, [Math.max(1, Math.min(500, Number(limit) || 50))]).catch(() => ({ rows: [] }));
        return (rows || []).map(row => ({
            operationId: row.operation_id,
            event: row.event,
            cluster: row.cluster,
            shardId: row.shard_id == null ? null : Number(row.shard_id),
            epoch: row.epoch == null ? null : Number(row.epoch),
            detail: row.detail,
            createdAt: row.created_at,
        }));
    }
}

module.exports = { PostgresShardStore, ensureTables, toShardIds, epochArrays };
