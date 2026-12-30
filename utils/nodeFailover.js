const { seasonDb } = require('../server/seasonDb');
const { sql } = require('drizzle-orm');

// Three-host failover configuration.
// Set NODE_ROLE=sn1 on panel.visionhost.com, NODE_ROLE=sn2 on wispbyte.com,
// and NODE_ROLE=sn3 on the third host (e.g. Replit).
// Priority: sn1 > sn2 > sn3
//
// Identity is resolved by utils/nodeIdentity.js so the failover heartbeat, the
// per-node status pulse and the monitoring worker all publish the SAME stable
// id. They used to disagree (the pulse fell back to the literal 'local'), which
// collapsed all three nodes into one monitoring row.
const { normalizeNodeRole, resolveNodeIdentity } = require('./nodeIdentity');
const { getBuildInfo } = require('../shared/buildInfo');

// Role priority: lower number = higher priority (wins the lease).
// sn1 always wins; sn2 beats sn3; sn3 is last resort.
const ROLE_PRIORITY = { sn1: 1, sn2: 2, sn3: 3 };

const NODE_IDENTITY = resolveNodeIdentity(process.env);
const NODE_ROLE = NODE_IDENTITY.role;
// Use NODE_ID / NODE_NAME if explicitly set; otherwise a stable role-based
// name. We deliberately skip process.env.HOSTNAME because hosting panels assign
// random container hostnames that change between restarts, which causes the
// DB to treat the same physical host as a brand-new node every time it starts.
const NODE_NAME = NODE_IDENTITY.nodeName;
const NODE_ID = NODE_IDENTITY.nodeId;

const HEARTBEAT_INTERVAL_MS = parseInt(process.env.FAILOVER_HEARTBEAT_INTERVAL_MS, 10) || 30000;
// Cadence used once the bot has seen no Discord activity for a while.
//
// Failover is a liveness guarantee: a standby must be able to detect that the
// active node has died and take over. That only works if the active node keeps
// publishing a liveness signal on a short, predictable cadence, so this
// DEFAULTS TO THE FAST CADENCE — an idle-but-alive active node keeps
// heartbeating every 30s and a standby takes over within ~45s of it actually
// dying.
//
// Setting it LONGER than Neon's ~5-minute suspend window (e.g. 360000) is an
// explicit trade-off: the endpoint can suspend and the Neon bill drops, but a
// standby then needs that whole window (idle cadence + grace) to notice the
// active node is gone. Do not set it unless you accept slow failover.
const IDLE_HEARTBEAT_INTERVAL_MS =
    parseInt(process.env.FAILOVER_IDLE_HEARTBEAT_INTERVAL_MS, 10) || HEARTBEAT_INTERVAL_MS;
// Extra tolerance beyond a writer's own interval before its heartbeat is stale.
// The old code compared age directly to FAILOVER_THRESHOLD_MS (45s), i.e. a
// 15s grace on the 30s heartbeat. Keeping that grace constant means a node on
// the fast cadence is judged exactly as before, while a node that has slowed to
// the idle cadence gets the same 15s grace on top of its longer interval.
const FAILOVER_THRESHOLD_MS = 45000;
const HEARTBEAT_GRACE_MS = Math.max(0, FAILOVER_THRESHOLD_MS - HEARTBEAT_INTERVAL_MS);
const MONITOR_INTERVAL_MS = 10000;

// How many consecutive missed heartbeats a standby must observe before it may
// take over. One missed beat is normal (GC pause, a slow query, a brief network
// blip) and must NEVER trigger a failover: with the default 2, a 30s heartbeat
// is only considered dead after ~75s (2 * 30s + 15s grace), i.e. two missed
// beats. Configurable so an operator can trade takeover speed for stability.
const FAILOVER_HEARTBEAT_MISSES = Math.max(
    1,
    parseInt(process.env.FAILOVER_HEARTBEAT_MISSES, 10) || 2,
);

// A node that stops heartbeating for this long is unhealthy for shard
// assignment. This MUST be the same value the shard coordinator uses, because
// it also decides when a returning node's recovery-stability clock restarts:
// with a longer value here than in utils/sharding/config.js, a node that was
// down for (coordinatorTimeout, thisTimeout) would come back "already stable"
// and reclaim its preferred shards before SHARD_RECOVERY_STABILITY_MS — the
// exact shard-stealing the recovery window exists to prevent. When sharding is
// enabled the resolved config is authoritative; otherwise fall back to the
// legacy single-active value.
const SHARD_FAILURE_TIMEOUT_MS = (() => {
    try {
        const { resolveShardConfig } = require('./sharding/config');
        const cfg = resolveShardConfig(process.env, { role: NODE_ROLE });
        if (cfg && cfg.enabled) return cfg.failureTimeoutMs;
    } catch (_) { /* fall through to the legacy value */ }
    return Math.max(
        HEARTBEAT_INTERVAL_MS * 2,
        parseInt(process.env.SHARD_FAILURE_TIMEOUT_MS, 10) || Math.max(HEARTBEAT_INTERVAL_MS * 3, 90000),
    );
})();

/**
 * Cadence to use for the next heartbeat. While the bot is handling Discord
 * events it stays at the fast interval (failover takeover stays ~45s); once the
 * bot has been quiet for a few minutes it drops to the idle interval so Neon can
 * suspend between touches. A deployment that wants a fixed cadence can set
 * FAILOVER_IDLE_HEARTBEAT_INTERVAL_MS equal to FAILOVER_HEARTBEAT_INTERVAL_MS.
 */
function currentHeartbeatIntervalMs() {
    if (IDLE_HEARTBEAT_INTERVAL_MS <= HEARTBEAT_INTERVAL_MS) return HEARTBEAT_INTERVAL_MS;
    try {
        return require('./activityGate').isIdle()
            ? IDLE_HEARTBEAT_INTERVAL_MS
            : HEARTBEAT_INTERVAL_MS;
    } catch (_) {
        return HEARTBEAT_INTERVAL_MS;
    }
}

/**
 * Is a heartbeat of `ageMs` still fresh, given the writer's own interval?
 * A node that has slowed down to the idle cadence must not be mistaken for a
 * dead node by a peer still running the fast cadence (which would trigger a
 * spurious takeover), so the tolerance scales with each writer's published
 * interval rather than a single fixed value.
 */
function isHeartbeatFresh(ageMs, intervalMs) {
    const base = Number(intervalMs) > 0 ? Number(intervalMs) : HEARTBEAT_INTERVAL_MS;
    return Number(ageMs) < base + HEARTBEAT_GRACE_MS;
}

/**
 * Stricter freshness used ONLY for takeover decisions. A standby must not take
 * over because a single heartbeat was missed, so the holder is considered alive
 * until it has missed `FAILOVER_HEARTBEAT_MISSES` beats (plus the same grace).
 * Status display keeps the 1-beat `isHeartbeatFresh` so a late pulse is shown
 * as STALE rather than silently ignored.
 */
function isHeartbeatFreshForTakeover(ageMs, intervalMs) {
    const base = Number(intervalMs) > 0 ? Number(intervalMs) : HEARTBEAT_INTERVAL_MS;
    return Number(ageMs) < base * FAILOVER_HEARTBEAT_MISSES + HEARTBEAT_GRACE_MS;
}

/**
 * Whether the current lease holder should be considered alive. A holder is
 * alive when its lease is fresh OR it has a fresh bot_node_status heartbeat.
 * The heartbeat arm matters because the lease's `last_seen` is not refreshed
 * until the holder's combined heartbeat+lease statement runs; a holder that is
 * still booting therefore has a fresh heartbeat but a briefly-stale lease, and
 * a lower-priority peer must NOT seize the lease from it (the "sn2/sn3 interact
 * while sn1 is online" race). Pure so it can be tested without a database.
 */
function isHolderConsideredAlive(leaseAgeMs, holderHeartbeatFresh) {
    return Number(leaseAgeMs) <= FAILOVER_THRESHOLD_MS || holderHeartbeatFresh === true;
}

/**
 * Does this row belong to us? A node owns the lease only when BOTH the node
 * name AND the role match. Hosting panels commonly give every node the same
 * NODE_NAME (e.g. "CloudeWave"), so comparing the name alone let sn3 treat
 * sn1's lease as its own — "Reusing existing lease for role=sn3" — leaving two
 * nodes active at once while sn1 was online.
 */
function isLeaseOwner(row, nodeName, role) {
    return Boolean(row) && row.owner_node_name === nodeName && row.owner_role === role;
}

/** True when the bot has seen no Discord activity for a while (see activityGate). */
function activityIsIdle() {
    try {
        return require('./activityGate').isIdle();
    } catch (_) {
        return false;
    }
}


let heartbeatTimer = null;
let tableReady = false;
let leaseTableReady = false;
// Set once this node has deliberately stepped down. A step-down calls
// markInactive() (heartbeat active=false) and then exits, but an in-flight
// heartbeat tick can land AFTER the active=false write and flip the row back
// to active=true — a "zombie" heartbeat that makes peers think a stepped-down
// node is still alive and keeps the fleet in a confused dual-active state.
// Once marked inactive, an active heartbeat is refused until the next explicit
// startHeartbeatLoop() (which clears the flag for a fresh takeover).
let inactiveMarked = false;

// Optional provider of live bot runtime stats (guild + member counts) that only
// the connected Discord client knows. Set via setStatsProvider() from index.js;
// the values ride on the heartbeat row so the dashboard can show the ACTUAL
// member count without any bot↔dashboard IPC.
let statsProvider = null;
function setStatsProvider(fn) {
    statsProvider = typeof fn === 'function' ? fn : null;
}

// Optional provider of the status-monitoring pulse. Set via setPulseProvider()
// from index.js; the pulse rides the same heartbeat cadence so every shard node
// keeps its monitor_node_pulse fresh without a second timer or pool.
let shardProvider = null;
/**
 * Register the active-active shard telemetry provider (see
 * utils/sharding/runtime.js). Returns `{ shardIds, shardReady, shardTotal,
 * startedAt, cpuPercent, ramMB, ramTotalMB, pid, version }` or null when
 * sharding is disabled. A provider failure must never break the heartbeat.
 */
function setShardProvider(fn) {
    shardProvider = typeof fn === 'function' ? fn : null;
}

let pulseProvider = null;
function setPulseProvider(fn) {
    pulseProvider = typeof fn === 'function' ? fn : null;
}

async function writePulse() {
    if (!pulseProvider) return;
    try {
        const pulse = await pulseProvider();
        if (pulse && pulse.nodeName) {
            // The active node's pulse rides the failover heartbeat, so its
            // published cadence is the heartbeat interval (not the standby
            // pulse loop's) — the worker uses this to size the staleness window.
            if (pulse.resource) pulse.resource.pulseIntervalMs = HEARTBEAT_INTERVAL_MS;
            const { upsertNodePulse } = require('../server/monitorDb');
            await upsertNodePulse(pulse);
        }
    } catch (err) {
        // A monitoring failure must never break the failover heartbeat.
        console.warn('[FAILOVER] pulse provider failed (heartbeat continues):', err.message);
    }
}

async function ensureTable() {
    if (tableReady) return;
    await seasonDb.execute(sql`
        CREATE TABLE IF NOT EXISTS bot_node_status (
            role VARCHAR(20) PRIMARY KEY,
            node_name VARCHAR(255) NOT NULL,
            last_heartbeat TIMESTAMP NOT NULL DEFAULT NOW(),
            active BOOLEAN NOT NULL DEFAULT false
        )
    `);
    // Self-migrate older tables that predate the live-stats columns.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS guild_count INTEGER`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS member_count BIGINT`);
    // The node publishes the cadence it is currently using, so a peer decides
    // whether the heartbeat is stale relative to the writer's own interval
    // instead of a single fixed threshold. Without this a node that has slowed
    // to the idle cadence would look dead to a peer on the fast cadence.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS heartbeat_interval_ms INTEGER`);
    // Active-active sharding telemetry (see utils/sharding/*). One row per node
    // still describes the node completely: which shards it serves, how many are
    // ready, and what it costs to run.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ids JSONB`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ready INTEGER`);
    // WHICH shards are READY (not just how many). Without this a dashboard can
    // only say "2/3 shards ready" and cannot tell whether the guild it is
    // looking at is on the one shard that is down.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_ready_ids JSONB`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_total INTEGER`);
    // The effective failover timing this process is running (lease, heartbeat,
    // failure timeout, recovery stability). The dashboard reports runtime values
    // instead of the documented ones.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_timing JSONB`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS started_at TIMESTAMP`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS cpu_pct NUMERIC`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS ram_mb INTEGER`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS ram_total_mb INTEGER`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS pid INTEGER`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS version VARCHAR(32)`);
    // Recovery stability: reset whenever the previous heartbeat is older than
    // the failure timeout, so a returning node serves its preferred shards only
    // after it has been stable for SHARD_RECOVERY_STABILITY_MS.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS stable_since TIMESTAMP`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS max_shards INTEGER`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS shard_count INTEGER`);
    // Which exact commit this process is running. The deployment verifier
    // compares it with the approved release; a stale process is visible here
    // even before it answers anything.
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS commit_sha VARCHAR(40)`);
    await seasonDb.execute(sql`ALTER TABLE bot_node_status ADD COLUMN IF NOT EXISTS release_id VARCHAR(64)`);
    tableReady = true;
}

async function ensureLeaseTable() {
    if (leaseTableReady) return;
    await seasonDb.execute(sql`
        CREATE TABLE IF NOT EXISTS bot_failover_lock (
            id INTEGER PRIMARY KEY DEFAULT 1,
            owner_node_name VARCHAR(255) NOT NULL,
            owner_role VARCHAR(20) NOT NULL,
            acquired_at TIMESTAMP NOT NULL DEFAULT NOW(),
            last_seen TIMESTAMP NOT NULL DEFAULT NOW()
        )
    `);
    leaseTableReady = true;
}

async function writeHeartbeat(role, active) {
    // Refuse to resurrect a node that has deliberately stepped down (see
    // inactiveMarked). markInactive() itself passes active=false and is allowed.
    if (active && inactiveMarked) return;
    await ensureTable();
    const buildInfo = getBuildInfo();
    // Live guild/member counts from the connected client, when a provider is
    // registered (only the ACTIVE node is logged in, so only it has counts).
    // A provider failure must never break the heartbeat itself.
    let guildCount = null;
    let memberCount = null;
    if (statsProvider) {
        try {
            const stats = await statsProvider();
            if (stats && Number.isFinite(Number(stats.guildCount))) guildCount = Number(stats.guildCount);
            if (stats && Number.isFinite(Number(stats.memberCount))) memberCount = Number(stats.memberCount);
        } catch (err) {
            console.warn('[FAILOVER] stats provider failed (heartbeat continues):', err.message);
        }
    }
    // Active-active telemetry: which shards this node serves and what it costs.
    let shard = null;
    if (shardProvider) {
        try {
            shard = await shardProvider();
        } catch (err) {
            console.warn('[SHARD] telemetry provider failed (heartbeat continues):', err.message);
        }
    }
    const intervalMs = currentHeartbeatIntervalMs();
    await seasonDb.execute(sql`
        INSERT INTO bot_node_status (
            role, node_name, last_heartbeat, active, guild_count, member_count, heartbeat_interval_ms,
            shard_ids, shard_ready, shard_ready_ids, shard_total, shard_timing, started_at, cpu_pct, ram_mb, ram_total_mb, pid, version,
            stable_since, max_shards, shard_count, commit_sha, release_id
        )
        VALUES (
            ${role}, ${NODE_NAME}, NOW(), ${active}, ${guildCount}, ${memberCount}, ${intervalMs},
            ${shard && shard.shardIds ? JSON.stringify(shard.shardIds) : null}::jsonb,
            ${shard ? shard.shardReady ?? null : null},
            ${shard && Array.isArray(shard.shardReadyIds) ? JSON.stringify(shard.shardReadyIds) : null}::jsonb,
            ${shard ? shard.shardTotal ?? null : null},
            ${shard && (shard.timing || shard.lifecycle)
                ? JSON.stringify({
                    ...(shard.timing || {}),
                    // Process / gateway / serving health rides the existing
                    // shard_timing JSONB column (no schema change) so the
                    // dashboard can distinguish "owns a shard" from "serves it".
                    ...(shard.lifecycle ? { lifecycle: shard.lifecycle } : {}),
                })
                : null}::jsonb,
            ${shard && shard.startedAt ? shard.startedAt : null},
            ${shard ? shard.cpuPercent ?? null : null},
            ${shard ? shard.ramMB ?? null : null},
            ${shard ? shard.ramTotalMB ?? null : null},
            ${shard ? shard.pid ?? null : null},
            ${shard ? shard.version ?? null : null},
            NOW(),
            ${shard ? shard.maxShards ?? null : null},
            ${shard ? shard.shardCount ?? null : null},
            ${buildInfo.commitSha},
            ${buildInfo.releaseId}
        )
        ON CONFLICT (role) DO UPDATE SET
            node_name = EXCLUDED.node_name,
            last_heartbeat = NOW(),
            active = EXCLUDED.active,
            guild_count = EXCLUDED.guild_count,
            member_count = EXCLUDED.member_count,
            heartbeat_interval_ms = EXCLUDED.heartbeat_interval_ms,
            shard_ids = EXCLUDED.shard_ids,
            shard_ready = EXCLUDED.shard_ready,
            shard_ready_ids = EXCLUDED.shard_ready_ids,
            shard_total = EXCLUDED.shard_total,
            shard_timing = EXCLUDED.shard_timing,
            started_at = EXCLUDED.started_at,
            cpu_pct = EXCLUDED.cpu_pct,
            ram_mb = EXCLUDED.ram_mb,
            ram_total_mb = EXCLUDED.ram_total_mb,
            pid = EXCLUDED.pid,
            version = EXCLUDED.version,
            max_shards = EXCLUDED.max_shards,
            shard_count = EXCLUDED.shard_count,
            commit_sha = EXCLUDED.commit_sha,
            release_id = EXCLUDED.release_id,
            -- A gap longer than the failure timeout is a restart / partition:
            -- restart the stability clock so the node reclaims its preferred
            -- shards only after SHARD_RECOVERY_STABILITY_MS of healthy beats.
            stable_since = CASE
                WHEN bot_node_status.last_heartbeat < NOW() - (${SHARD_FAILURE_TIMEOUT_MS}::int * INTERVAL '1 millisecond')
                    THEN NOW()
                ELSE COALESCE(bot_node_status.stable_since, NOW())
            END
    `);
    await writePulse();
}

/**
 * Heartbeat + lease refresh in ONE round trip.
 *
 * These ran as two separate statements every 30s for the life of the process, so
 * the connection/scheduling overhead was paid twice. Neither can be deferred or
 * backed off (the failover lease is a liveness guarantee), but they can share a
 * single statement: the heartbeat upsert runs in a data-modifying CTE and the
 * lease UPDATE is the outer command, whose row count is the "still hold the
 * lease" signal the caller expects.
 *
 * @returns {Promise<boolean>} true when this node still holds the lease.
 */
async function writeHeartbeatWithLease(role) {
    // A stepped-down node must not overwrite its active=false row from a
    // still-armed tick. Treat it as "lease not held" so the caller takes the
    // same step-down path instead of resurrecting the node.
    if (inactiveMarked) return false;
    await ensureTable();
    if (!leaseTableReady) {
        try { await ensureLeaseTable(); } catch (_) { /* handled below */ }
    }

    let guildCount = null;
    let memberCount = null;
    if (statsProvider) {
        try {
            const stats = await statsProvider();
            if (stats && Number.isFinite(Number(stats.guildCount))) guildCount = Number(stats.guildCount);
            if (stats && Number.isFinite(Number(stats.memberCount))) memberCount = Number(stats.memberCount);
        } catch (err) {
            console.warn('[FAILOVER] stats provider failed (heartbeat continues):', err.message);
        }
    }

    const intervalMs = currentHeartbeatIntervalMs();
    const buildInfo = getBuildInfo();
    const result = await seasonDb.execute(sql`
        WITH hb AS (
            INSERT INTO bot_node_status (role, node_name, last_heartbeat, active, guild_count, member_count, heartbeat_interval_ms, stable_since, commit_sha, release_id)
            VALUES (${role}, ${NODE_NAME}, NOW(), true, ${guildCount}, ${memberCount}, ${intervalMs}, NOW(), ${buildInfo.commitSha}, ${buildInfo.releaseId})
            ON CONFLICT (role) DO UPDATE SET
                node_name = EXCLUDED.node_name,
                last_heartbeat = NOW(),
                active = EXCLUDED.active,
                guild_count = EXCLUDED.guild_count,
                member_count = EXCLUDED.member_count,
                heartbeat_interval_ms = EXCLUDED.heartbeat_interval_ms,
                commit_sha = EXCLUDED.commit_sha,
                release_id = EXCLUDED.release_id,
                stable_since = CASE
                    WHEN bot_node_status.last_heartbeat < NOW() - (${SHARD_FAILURE_TIMEOUT_MS}::int * INTERVAL '1 millisecond')
                        THEN NOW()
                    ELSE COALESCE(bot_node_status.stable_since, NOW())
                END
            RETURNING 1
        )
        UPDATE bot_failover_lock
        SET last_seen = NOW()
        WHERE id = 1 AND owner_node_name = ${NODE_NAME} AND owner_role = ${role}
    `);
    // Publish the status pulse on EVERY steady-state tick, not only on the
    // boot/fallback writeHeartbeat() path. The combined heartbeat+lease
    // statement above replaced the heartbeat+lease pair on the hot path, but it
    // never called writePulse() — so the active node wrote its
    // monitor_node_pulse row once at boot and then went silent. After ~3 missed
    // beats (90s) the monitoring worker classified the still-running active node
    // as unavailable, which surfaced as a false "Shard Node 1: OUTAGE" and
    // "PrimeBot: OUTAGE" on the public Stats page. Failures here must never
    // break the heartbeat, so writePulse() swallows its own errors.
    await writePulse();
    return Number(result?.rowCount || 0) > 0;
}

/**
 * Wait until `role` reports itself inactive (or its heartbeat goes stale).
 *
 * Used by a node that just reclaimed the lease before it logs in: two gateway
 * sessions for the same bot receive the same interactions, so every command
 * would run twice until the covering node stepped down. Waiting here means the
 * fleet is never double-active, at the cost of a few seconds on promotion.
 */
async function waitForNodeInactive(role, { timeoutMs = 15000, intervalMs = 250 } = {}) {
    if (!role) return true;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        try {
            const row = await getStatus(role);
            if (!row) return true;
            if (row.active !== true) return true;
            if (!isHeartbeatFresh(Number(row.age_ms), row.heartbeat_interval_ms)) return true;
        } catch (_) {
            return true; // never block a takeover on a status read failure
        }
        if (Date.now() >= deadline) return false;
        // Ref'd on purpose: this timer IS the work being awaited. Unref'd, an
        // idle process would exit mid-wait and the takeover would never happen.
        await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
}

async function getStatus(role) {
    await ensureTable();
    // Compute heartbeat age using the DATABASE's clock (NOW()), not this
    // process's local clock. The two hosts running this bot are separate
    // physical machines and their system clocks can drift out of sync with
    // each other; comparing a remote timestamp against a local Date.now()
    // can make a perfectly fresh heartbeat look stale (or vice versa),
    // causing both nodes to think they should be active at the same time.
    const result = await seasonDb.execute(sql`
        SELECT role, node_name, last_heartbeat, active, heartbeat_interval_ms,
               guild_count, member_count, shard_ids, shard_ready, shard_total,
               started_at, cpu_pct, ram_mb, ram_total_mb, pid, version,
               stable_since, max_shards,
               EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms,
               CASE WHEN started_at IS NULL THEN NULL
                    ELSE EXTRACT(EPOCH FROM (NOW() - started_at)) END AS uptime_s
        FROM bot_node_status
        WHERE role = ${role}
    `);
    const row = (result.rows || result)[0];
    return row || null;
}

async function getPrimaryAgeMs() {
    const row = await getStatus('sn1');
    if (!row || !row.active) return Infinity;
    return Number(row.age_ms);
}

// Looks for any OTHER node that is currently marked active with a fresh
// heartbeat AND has a higher priority than selfRole (lower number).
// selfRole is optional; when omitted any other active node is returned.
//
// Self is excluded by ROLE, not by name: bot_node_status is keyed by role, and
// hosting panels routinely give every node the same NODE_NAME. Filtering on
// `node_name != self` therefore matched nothing, so a standby concluded "no
// other active node" and took over while the real active node was online.
async function getOtherActiveNode(selfNodeName, selfRole) {
    await ensureTable();
    const select = sql`
        SELECT role, node_name, last_heartbeat, active,
               EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) * 1000 AS age_ms,
               heartbeat_interval_ms
        FROM bot_node_status
        WHERE active = true
    `;
    const result = await seasonDb.execute(
        selfRole
            ? sql`${select} AND role != ${selfRole}`
            : sql`${select} AND node_name != ${selfNodeName}`
    );
    const rows = result.rows || result;
    const selfPriority = ROLE_PRIORITY[selfRole] ?? 99;
    for (const row of rows) {
        const ageMs = Number(row.age_ms);
        // A peer is still "active" until it has missed several beats; one late
        // heartbeat must not make a standby think the fleet is leaderless.
        if (!isHeartbeatFreshForTakeover(ageMs, row.heartbeat_interval_ms)) continue;
        const otherPriority = ROLE_PRIORITY[row.role] ?? 99;
        // Only return nodes that have HIGHER priority (lower number) than us,
        // so sn2 never steps down because sn3 became active.
        if (selfRole && otherPriority >= selfPriority) continue;
        return { role: row.role, nodeName: row.node_name, ageMs };
    }
    return null;
}

function startHeartbeatLoop(role, onLeaseStolen) {
    stopHeartbeatLoop();
    // A fresh takeover clears any previous step-down so this node may heartbeat
    // active again. stopHeartbeatLoop() above already disarms the old timer.
    inactiveMarked = false;
    console.log(`[FAILOVER] Starting heartbeat loop for role=${role} node=${NODE_NAME} (fast=${HEARTBEAT_INTERVAL_MS}ms idle=${IDLE_HEARTBEAT_INTERVAL_MS}ms)`);
    writeHeartbeat(role, true)
        .then(() => refreshLease(NODE_NAME, role))
        .then(() => console.log(`[FAILOVER] Initial heartbeat written for role=${role} node=${NODE_NAME}`))
        .catch(err => console.error(`[FAILOVER] Heartbeat write failed for ${role}:`, err.message));

    // Self-scheduling tick instead of setInterval: each tick re-reads the
    // activity gate and picks the fast cadence while the bot is in use, or the
    // long idle cadence once it has gone quiet so Neon can suspend. A fixed
    // 30s loop kept the compute endpoint awake 24/7 and spent the whole free
    // allowance on an idle bot — the actual cause of the overage.
    const tick = () => {
        // One combined statement instead of the previous heartbeat-write +
        // lease-refresh pair. If the combined statement ever fails, fall back to
        // the two original calls so failover correctness never depends on the
        // optimisation.
        writeHeartbeatWithLease(role)
            .then(stillHaveLease => {
                if (!stillHaveLease && typeof onLeaseStolen === 'function') {
                    console.warn(`[FAILOVER] Lease no longer held for ${role} (stolen by higher-priority node). Triggering step-down.`);
                    onLeaseStolen();
                }
            })
            .catch(() => {
                writeHeartbeat(role, true)
                    .then(() => refreshLease(NODE_NAME, role))
                    .then(stillHaveLease => {
                        if (!stillHaveLease && typeof onLeaseStolen === 'function') {
                            console.warn(`[FAILOVER] Lease no longer held for ${role} (stolen by higher-priority node). Triggering step-down.`);
                            onLeaseStolen();
                        }
                    })
                    .catch(err => console.error(`[FAILOVER] Heartbeat write failed for ${role}:`, err.message));
            })
            .finally(() => {
                if (!heartbeatTimer) return; // stopped during the write
                heartbeatTimer = setTimeout(tick, currentHeartbeatIntervalMs());
                heartbeatTimer.unref?.();
            });
    };
    heartbeatTimer = setTimeout(tick, HEARTBEAT_INTERVAL_MS);
    heartbeatTimer.unref?.();
}

/**
 * Active-active heartbeat: publishes the node row + pulse on the normal cadence
 * WITHOUT touching the failover lease. In active-active sharding there is no
 * single active node, so the lease must not gate anything; this loop only makes
 * the node visible to the coordinator and the status surfaces.
 */
function startShardHeartbeatLoop(role, { onTick = null, isActive = null } = {}) {
    stopHeartbeatLoop();
    const tick = async () => {
        try {
            const active = typeof isActive === 'function' ? Boolean(await isActive()) : true;
            await writeHeartbeat(role, active);
            if (onTick) await onTick();
        } catch (err) {
            console.warn('[SHARD] heartbeat tick failed:', err.message);
        }
    };
    tick();
    heartbeatTimer = setInterval(tick, currentHeartbeatIntervalMs());
    if (heartbeatTimer.unref) heartbeatTimer.unref();
    return heartbeatTimer;
}

function stopHeartbeatLoop() {
    if (heartbeatTimer) {
        // The loop is self-scheduling with setTimeout; clearTimeout also clears
        // a timeout handle, and the pending tick checks the handle before
        // rescheduling, so no tick is left armed.
        clearTimeout(heartbeatTimer);
        heartbeatTimer = null;
    }
}

async function markInactive(role) {
    // Disarm the loop and block any further active heartbeat BEFORE writing
    // active=false, so an in-flight tick cannot race past us and flip the row
    // back to true after we have stepped down.
    stopHeartbeatLoop();
    inactiveMarked = true;
    try {
        await writeHeartbeat(role, false);
    } catch (err) {
        console.error(`[FAILOVER] Failed to mark ${role} inactive:`, err.message);
    }
}

async function acquireLease(role, nodeName) {
    try {
        // Inside the try: an unreachable database must return "not acquired"
        // (fail safe) instead of throwing into the caller.
        await ensureLeaseTable();
        console.log(`[FAILOVER] Attempting to acquire lease for role=${role} node=${nodeName}`);
        const insertResult = await seasonDb.execute(sql`
            INSERT INTO bot_failover_lock (id, owner_node_name, owner_role, acquired_at, last_seen)
            VALUES (1, ${nodeName}, ${role}, NOW(), NOW())
            ON CONFLICT (id) DO NOTHING
        `);
        const inserted = Number(insertResult?.rowCount || 0) > 0;
        if (inserted) {
            console.log(`[FAILOVER] Lease acquired successfully for role=${role} node=${nodeName}`);
            return { acquired: true, ownerNodeName: nodeName, ownerRole: role, stolen: false };
        }

        const existing = await seasonDb.execute(sql`
            SELECT owner_node_name, owner_role,
                   EXTRACT(EPOCH FROM (NOW() - last_seen)) * 1000 AS age_ms
            FROM bot_failover_lock
            WHERE id = 1
        `);
        const row = (existing.rows || existing)[0];
        if (!row) {
            return { acquired: true, ownerNodeName: nodeName, ownerRole: role, stolen: false };
        }

        if (isLeaseOwner(row, nodeName, role)) {
            await seasonDb.execute(sql`
                UPDATE bot_failover_lock
                SET last_seen = NOW()
                WHERE id = 1 AND owner_node_name = ${nodeName} AND owner_role = ${role}
            `);
            console.log(`[FAILOVER] Reusing existing lease for role=${role} node=${nodeName}`);
            return { acquired: true, ownerNodeName: nodeName, ownerRole: role, stolen: false };
        }

        const ageMs = Number(row.age_ms || 0);
        const myPriority    = ROLE_PRIORITY[role]            ?? 99;
        const holderPriority = ROLE_PRIORITY[row.owner_role] ?? 99;

        // Is the CURRENT holder alive? The lease's own `last_seen` is only
        // refreshed by (a) the holder's combined heartbeat+lease statement and
        // (b) the holder's startup acquireLease(). A holder that is mid-startup
        // can leave a lease that looks stale for a few seconds even though its
        // bot_node_status heartbeat is perfectly fresh. Treating that as "stale"
        // is what let a lower-priority node (sn2/sn3) seize the lease from a
        // healthy sn1 that was still booting — the "sn2 and sn3 interact while
        // sn1 is online" symptom. So a holder is considered alive when EITHER
        // its lease is fresh OR it has a fresh heartbeat.
        const holderStatus = await getStatus(row.owner_role);
        // Multiple missed beats are required before a lower-priority node may
        // seize the lease; a single dropped heartbeat keeps the holder alive.
        const holderHeartbeatFresh = Boolean(holderStatus)
            && holderStatus.active
            && isHeartbeatFreshForTakeover(Number(holderStatus.age_ms), holderStatus.heartbeat_interval_ms);

        // Higher-priority node always reclaims the lease unconditionally.
        // sn1 > sn2 > sn3.  This makes "set NODE_ROLE=sn1 and restart" the
        // reliable way to promote a host without manual DB edits.
        if (myPriority < holderPriority) {
            await seasonDb.execute(sql`
                UPDATE bot_failover_lock
                SET owner_node_name = ${nodeName}, owner_role = ${role}, acquired_at = NOW(), last_seen = NOW()
                WHERE id = 1
            `);
            // Distinguish a normal "I was offline, lower-priority covered, now I'm back"
            // reclaim from a genuine dual-active conflict where the other node is still fresh.
            // A fresh heartbeat counts as "was covering" even if the lease briefly
            // looked stale (the starting-node race).
            const wasCovering = ageMs < FAILOVER_THRESHOLD_MS || holderHeartbeatFresh;
            if (wasCovering) {
                console.log(`[FAILOVER] ${role} returning — reclaiming lease from ${row.owner_node_name} (role=${row.owner_role}) which was covering while offline (lease age=${Math.round(ageMs / 1000)}s). It will step down shortly.`);
            } else {
                console.warn(`[FAILOVER] ${role} reclaiming stale lease from ${row.owner_node_name} (role=${row.owner_role}, lease age=${Math.round(ageMs / 1000)}s)`);
            }
            return {
                acquired: true,
                ownerNodeName: nodeName,
                ownerRole: role,
                stolen: true,
                wasCovering,
                previousOwner: { nodeName: row.owner_node_name, role: row.owner_role },
            };
        }

        // Lower-priority node (or equal) only takes over when the holder is not
        // considered alive (stale lease AND no fresh heartbeat). Requiring both
        // closes the race where a healthy starting node (fresh heartbeat,
        // briefly stale lease) was displaced by sn2/sn3.
        if (myPriority >= holderPriority && !isHolderConsideredAlive(ageMs, holderHeartbeatFresh)) {
            await seasonDb.execute(sql`
                UPDATE bot_failover_lock
                SET owner_node_name = ${nodeName}, owner_role = ${role}, acquired_at = NOW(), last_seen = NOW()
                WHERE id = 1
            `);
            console.warn(`[FAILOVER] Lease expired for ${row.owner_node_name}; ${role} taking over as node=${nodeName}`);
            return {
                acquired: true,
                ownerNodeName: nodeName,
                ownerRole: role,
                stolen: true,
                previousOwner: { nodeName: row.owner_node_name, role: row.owner_role },
            };
        }

        const why = holderHeartbeatFresh
            ? `holder ${row.owner_node_name} (role=${row.owner_role}) has a fresh heartbeat`
            : `lease held by ${row.owner_node_name}`;
        console.warn(`[FAILOVER] ${why} (lease age=${Math.round(ageMs / 1000)}s); ${role} standing by`);
        return { acquired: false, ownerNodeName: row.owner_node_name, ownerRole: row.owner_role, ageMs };
    } catch (err) {
        console.error('[FAILOVER] Lease acquisition failed:', err.message);
        return { acquired: false, ownerNodeName: null, ownerRole: role, ageMs: Infinity };
    }
}

async function refreshLease(nodeName, role) {
    try {
        await ensureLeaseTable();
        const result = await seasonDb.execute(sql`
            UPDATE bot_failover_lock
            SET last_seen = NOW()
            WHERE id = 1 AND owner_node_name = ${nodeName} AND owner_role = ${role}
        `);
        return Number(result?.rowCount || 0) > 0;
    } catch (err) {
        console.error('[FAILOVER] Lease heartbeat refresh failed:', err.message);
        return false;
    }
}

async function getLease() {
    try {
        await ensureLeaseTable();
        const result = await seasonDb.execute(sql`
            SELECT owner_node_name, owner_role,
                   EXTRACT(EPOCH FROM (NOW() - last_seen)) * 1000 AS age_ms
            FROM bot_failover_lock
            WHERE id = 1
        `);
        const row = (result.rows || result)[0];
        if (!row) return null;
        return { ownerNodeName: row.owner_node_name, ownerRole: row.owner_role, ageMs: Number(row.age_ms) };
    } catch (err) {
        console.error('[FAILOVER] getLease failed:', err.message);
        return null;
    }
}

async function releaseLease(nodeName, role) {
    try {
        await ensureLeaseTable();
        // Scope by role when known so a node sharing a name with another role
        // (all three hosts are often named the same on the panel) can never
        // delete a lease it does not own.
        await (role
            ? seasonDb.execute(sql`
                DELETE FROM bot_failover_lock
                WHERE id = 1 AND owner_node_name = ${nodeName} AND owner_role = ${role}
            `)
            : seasonDb.execute(sql`
                DELETE FROM bot_failover_lock
                WHERE id = 1 AND owner_node_name = ${nodeName}
            `));
    } catch (err) {
        console.error('[FAILOVER] Lease release failed:', err.message);
    }
}

// Explicit lease transfer. This is the API that was missing from the shardnode
// failover flow. It moves the single-row bot_failover_lock ownership to a new
// bearer (targetNodeName / targetRole) instead of only supporting "acquire" and
// "delete" at the database boundary.
async function transferLease(targetNodeName, targetRole, fromNodeName = null, { force = false } = {}) {
    try {
        await ensureLeaseTable();
        const current = await getLease();
        if (!current) {
            await seasonDb.execute(sql`
                INSERT INTO bot_failover_lock (id, owner_node_name, owner_role, acquired_at, last_seen)
                VALUES (1, ${targetNodeName}, ${targetRole}, NOW(), NOW())
                ON CONFLICT (id) DO UPDATE SET
                    owner_node_name = EXCLUDED.owner_node_name,
                    owner_role = EXCLUDED.owner_role,
                    acquired_at = NOW(),
                    last_seen = NOW()
            `);
            return {
                transferred: true,
                ownerNodeName: targetNodeName,
                ownerRole: targetRole,
                reason: 'created lease row during transfer',
            };
        }

        if (fromNodeName && current.ownerNodeName !== fromNodeName && !force) {
            console.warn(`[FAILOVER] Lease transfer request rejected: current owner is ${current.ownerNodeName} instead of ${fromNodeName}.`);
            return {
                transferred: false,
                ownerNodeName: current.ownerNodeName,
                ownerRole: current.ownerRole,
                ageMs: current.ageMs,
                reason: 'owner mismatch',
            };
        }

        const result = await seasonDb.execute(sql`
            UPDATE bot_failover_lock
            SET owner_node_name = ${targetNodeName}, owner_role = ${targetRole}, acquired_at = NOW(), last_seen = NOW()
            WHERE id = 1
        `);
        const rowCount = Number(result?.rowCount || 0);
        if (rowCount <= 0) {
            return {
                transferred: false,
                ownerNodeName: current.ownerNodeName,
                ownerRole: current.ownerRole,
                ageMs: current.ageMs,
                reason: 'lease row was not updated',
            };
        }

        console.log(`[FAILOVER] Lease transferred from ${current.ownerNodeName} to ${targetNodeName} (${targetRole}).`);
        return {
            transferred: true,
            ownerNodeName: targetNodeName,
            ownerRole: targetRole,
            ageMs: 0,
            reason: 'lease updated',
        };
    } catch (err) {
        console.error('[FAILOVER] Lease transfer failed:', err.message);
        return {
            transferred: false,
            ownerNodeName: null,
            ownerRole: null,
            ageMs: Infinity,
            reason: err.message,
        };
    }
}

// Returns true when the lease is currently held by a DIFFERENT node that has
// HIGHER priority than selfRole (lower ROLE_PRIORITY number).  Used by the
// post-takeover standby monitor so it can step down the moment a higher-priority
// node reclaims the lease — without waiting for that node to write its first
// heartbeat to bot_node_status (which only happens after login).
async function isLeaseHeldByHigherPriority(selfRole, selfNodeName) {
    try {
        const lease = await getLease();
        if (!lease) return false;
        // "Mine" means the same node AND the same role — a peer that shares the
        // panel's node name but runs another role is a different node.
        if (isLeaseOwner(
            { owner_node_name: lease.ownerNodeName, owner_role: lease.ownerRole },
            selfNodeName,
            selfRole
        )) return false;
        const myPriority     = ROLE_PRIORITY[selfRole]       ?? 99;
        const holderPriority = ROLE_PRIORITY[lease.ownerRole] ?? 99;
        return holderPriority < myPriority;
    } catch (err) {
        console.error('[FAILOVER] isLeaseHeldByHigherPriority check failed:', err.message);
        return false;
    }
}

/**
 * Shared ownership registry rows, for the bot's own `$stats` view. Reads the
 * same table the coordinator uses; a missing table degrades to `[]`.
 */
async function getShardAssignments() {
    try {
        await ensureTable();
        const result = await seasonDb.execute(sql`
            SELECT shard_id, owner_role, owner_node, preferred_role, epoch,
                   assignment_reason, recovery_status, assigned_at,
                   EXTRACT(EPOCH FROM (NOW() - renewed_at)) * 1000 AS age_ms
            FROM bot_shard_assignment
            ORDER BY shard_id
        `);
        return (result.rows || []).map(row => ({
            shardId: Number(row.shard_id),
            ownerRole: String(row.owner_role || '').toLowerCase(),
            ownerNode: row.owner_node,
            preferredRole: row.preferred_role ? String(row.preferred_role).toLowerCase() : null,
            epoch: Number(row.epoch) || 0,
            assignmentReason: row.assignment_reason || null,
            recoveryStatus: row.recovery_status || null,
            assignedAt: row.assigned_at || null,
            ageMs: row.age_ms == null ? null : Math.round(Number(row.age_ms)),
        }));
    } catch (_) {
        return [];
    }
}

async function getShardEvents(limit = 20) {
    try {
        await ensureTable();
        const safeLimit = Math.max(1, Math.min(100, Number(limit) || 20));
        const result = await seasonDb.execute(sql`
            SELECT event_type, shard_id, from_role, to_role, reason, detail, created_at
            FROM bot_shard_events
            ORDER BY created_at DESC
            LIMIT ${safeLimit}
        `);
        return (result.rows || []).map(row => ({
            type: row.event_type,
            shardId: row.shard_id == null ? null : Number(row.shard_id),
            fromRole: row.from_role ? String(row.from_role).toLowerCase() : null,
            toRole: row.to_role ? String(row.to_role).toLowerCase() : null,
            reason: row.reason || null,
            detail: row.detail || null,
            at: row.created_at || null,
        }));
    } catch (_) {
        return [];
    }
}

module.exports = {
    NODE_ROLE,
    NODE_NAME,
    NODE_ID,
    ROLE_PRIORITY,
    HEARTBEAT_INTERVAL_MS,
    IDLE_HEARTBEAT_INTERVAL_MS,
    FAILOVER_HEARTBEAT_MISSES,
    currentHeartbeatIntervalMs,
    isHeartbeatFresh,
    isHeartbeatFreshForTakeover,
    isHolderConsideredAlive,
    activityIsIdle,
    FAILOVER_THRESHOLD_MS,
    MONITOR_INTERVAL_MS,
    ensureTable,
    writeHeartbeat,
    writeHeartbeatWithLease,
    setStatsProvider,
    setPulseProvider,
    setShardProvider,
    startShardHeartbeatLoop,
    getStatus,
    getShardAssignments,
    getShardEvents,
    getPrimaryAgeMs,
    getOtherActiveNode,
    waitForNodeInactive,
    getLease,
    startHeartbeatLoop,
    stopHeartbeatLoop,
    markInactive,
    acquireLease,
    refreshLease,
    releaseLease,
    transferLease,
    isLeaseHeldByHigherPriority,
};
