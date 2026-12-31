/**
 * Cluster / sharding configuration.
 *
 * Two cluster modes are supported:
 *
 *   active-active (default) — every healthy node serves its deterministic
 *       preferred slice of the Discord shard set. A shared, database-backed
 *       registry (bot_shard_assignment) guarantees one owner per shard and
 *       reassigns a failed node's shards to the remaining healthy nodes.
 *       A recovered node reclaims its preferred shards after a stability
 *       period. `dynamic` is accepted as a backwards-compatible alias.
 *
 *   static — the legacy single-active priority failover. Exactly one node
 *       serves EVERY shard (sn1 > sn2 > sn3, leased through bot_failover_lock)
 *       and the others stand by. Kept for deployments that do not want a
 *       shared shard registry.
 *
 * Everything is environment driven and inert unless SHARD_COUNT is set, so a
 * single-process deployment behaves exactly as before.
 */

const DEFAULTS = Object.freeze({
    shardCount: 0,
    nodes: ['sn1', 'sn2', 'sn3'],
    strategy: 'balanced',
    reassignPolicy: 'balanced',
    // Timing that makes an offline node's shards move within ~1 minute:
    //   beat every 15s, declare the node dead after 3 missed beats (45s), and
    //   let its lease lapse at 60s — the lease, not the timeout, is what makes
    //   a shard claimable, so a live owner is never preempted.
    leaseMs: 60000,
    heartbeatMs: 15000,
    failureTimeoutMs: 45000,
    recoveryStabilityMs: 60000,
    recoveryBatch: 2,
    coordinatorUrl: null,
    coordinatorToken: null,
    coordinatorTimeoutMs: 4000,
    maxPerNode: 0,
    maxCpuPercent: 85,
    maxRamPercent: 85,
    gatewayLostTimeoutMs: 90000,
    shardAddDelayMs: 500,
    reconcileIntervalMs: 10000,
    fullReconcileIntervalMs: 30000,
    // How long a shard may stay claimable with no node under its soft CPU/RAM
    // threshold before an alive-but-hot node takes it anyway (so a shard is
    // never dark forever, and a momentary spike never migrates work).
    degradedGraceMs: 60000,
    // Lease renewal cadence on the cheap tick. Must be well under the lease so
    // a single missed renew cannot expire ownership: lease/3 by default.
    renewIntervalMs: 0,
    disconnectFailureThreshold: 3,
    failoverEnabled: true,
    // Runtime adoption of a newly claimed shard. Bounded because
    // `WebSocketShard.connect()` waits for READY and never rejects on a hung
    // handshake; retried with backoff because releasing on the first failure made
    // two survivors ping-pong the same shard forever.
    adoptTimeoutMs: 30000,
    // How long a transferred shard may stay connected-but-not-READY before the
    // adoption is treated as failed and retried. discord.js marks a shard READY
    // once every expected guild arrives (or after `waitGuildTimeout`, 15s), so
    // this must be comfortably larger — a shorter value would re-adopt shards
    // Discord is still filling.
    shardReadyTimeoutMs: 90000,
    adoptMaxFailures: 3,
    adoptBackoffMs: 30000,
    adoptBackoffMaxMs: 600000,
    // A node that cannot adopt its claimed shards needs a process restart (the
    // shard set is applied at login). Rate-limited so a broken gateway cannot
    // become a restart loop.
    restartCooldownMs: 600000,
    // After this node gives up a shard (adopted-but-never-READY, fatal close,
    // repeated reconnects) it must not immediately claim the SAME shard again:
    // that is the release -> claim -> fail loop with a registry write each pass.
    // The cooldown gives the registry a stable "unowned" window for the rest of
    // the fleet to act on, and makes the failure visible instead of a quiet loop.
    releasedShardCooldownMs: 600000,
    // 'active-active' (alias 'dynamic') | 'static'
    mode: 'active-active',
});

const MODES = ['active-active', 'dynamic', 'static'];
const REASSIGN_POLICIES = ['balanced', 'least-shards', 'preferred-first'];

function toInt(value, fallback) {
    const n = Number.parseInt(value, 10);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function toBool(value, fallback) {
    if (value == null || value === '') return fallback;
    const normalized = String(value).trim().toLowerCase();
    if (['1', 'true', 'yes', 'on', 'enabled'].includes(normalized)) return true;
    if (['0', 'false', 'no', 'off', 'disabled'].includes(normalized)) return false;
    return fallback;
}

function parseNodeList(raw) {
    const list = String(raw || '')
        .split(',')
        .map(v => v.trim().toLowerCase())
        .filter(Boolean);
    return list.length ? [...new Set(list)] : [...DEFAULTS.nodes];
}

/**
 * Resolve the sharding configuration for this process.
 *
 * `enabled` is true only when SHARD_COUNT is a positive integer, so every
 * existing single-process deployment keeps its current behaviour untouched.
 *
 * @param {NodeJS.ProcessEnv} [env]
 * @param {{ role?: string }} [opts]
 */
function resolveShardConfig(env = process.env, { role = null } = {}) {
    const shardCount = toInt(env.SHARD_COUNT, DEFAULTS.shardCount);
    // An explicit SHARD_NODES list is authoritative: a node whose role is not in
    // it owns nothing (a 4th box must not silently steal a share). With the list
    // unset we default to sn1..sn3 and make sure this node is in it.
    const explicitNodes = String(env.SHARD_NODES || '').trim().length > 0;
    const nodes = parseNodeList(env.SHARD_NODES);
    const strategy = String(env.SHARD_STRATEGY || DEFAULTS.strategy).trim().toLowerCase();
    const rawMode = String(env.SHARD_CLUSTER_MODE || env.SHARD_MODE || DEFAULTS.mode).trim().toLowerCase();
    // `dynamic` was the previous name for the claim-based coordinator. It is
    // now the normal operating mode and reported as `active-active`.
    const mode = rawMode === 'dynamic'
        ? 'active-active'
        : (MODES.includes(rawMode) ? rawMode : DEFAULTS.mode);
    const rawPolicy = String(env.SHARD_REASSIGN_POLICY || DEFAULTS.reassignPolicy).trim().toLowerCase();
    const reassignPolicy = REASSIGN_POLICIES.includes(rawPolicy) ? rawPolicy : DEFAULTS.reassignPolicy;
    const leaseMs = Math.max(5000, toInt(env.SHARD_LEASE_MS, DEFAULTS.leaseMs));
    const heartbeatMs = Math.max(5000, toInt(env.SHARD_HEARTBEAT_INTERVAL_MS, DEFAULTS.heartbeatMs));
    // The active-active node heartbeat loop is nodeFailover's loop, whose cadence
    // is FAILOVER_HEARTBEAT_INTERVAL_MS (30s by default). SHARD_HEARTBEAT_INTERVAL_MS
    // only tunes the standby re-claim cadence, so judging "dead" against it would
    // declare a healthy node dead on ONE missed 30s beat. The failure floor uses
    // the slower of the two published cadences.
    const failoverHeartbeatMs = Math.max(5000, toInt(env.FAILOVER_HEARTBEAT_INTERVAL_MS, 30000));
    const effectiveHeartbeatMs = Math.max(heartbeatMs, failoverHeartbeatMs);
    // A failure timeout shorter than two heartbeat intervals would mark healthy
    // nodes dead on a single dropped beat, so it is raised to that floor. It is
    // deliberately NOT raised to the lease: detection and reclaimability are
    // different things (see timing.reclaimAfterMs).
    const requestedFailureTimeoutMs = toInt(env.SHARD_FAILURE_TIMEOUT_MS, DEFAULTS.failureTimeoutMs)
        || DEFAULTS.failureTimeoutMs;
    const failureTimeoutMs = Math.max(effectiveHeartbeatMs * 2, requestedFailureTimeoutMs);
    const timingWarnings = [];
    if (requestedFailureTimeoutMs < effectiveHeartbeatMs * 2) {
        timingWarnings.push(
            `SHARD_FAILURE_TIMEOUT_MS=${requestedFailureTimeoutMs} is shorter than two heartbeats (${effectiveHeartbeatMs * 2}ms, heartbeat=${effectiveHeartbeatMs}ms) — using ${failureTimeoutMs}ms so one dropped beat cannot declare a healthy node dead.`,
        );
    }
    if (leaseMs < heartbeatMs * 2) {
        timingWarnings.push(
            `SHARD_LEASE_MS=${leaseMs} is shorter than two heartbeats (${heartbeatMs * 2}ms) — a healthy owner could lose its lease between beats. Raise it to at least ${heartbeatMs * 2}ms.`,
        );
    }
    if (failureTimeoutMs > leaseMs) {
        timingWarnings.push(
            `SHARD_FAILURE_TIMEOUT_MS=${failureTimeoutMs} is longer than SHARD_LEASE_MS=${leaseMs}: a shard only becomes claimable when its lease lapses, so reassignment waits ${failureTimeoutMs}ms.`,
        );
    }
    const recoveryStabilityMs = toInt(env.SHARD_RECOVERY_STABILITY_MS, DEFAULTS.recoveryStabilityMs);
    const recoveryBatch = Math.max(1, toInt(env.SHARD_RECOVERY_BATCH, DEFAULTS.recoveryBatch));
    const explicitMax = toInt(env.SHARD_MAX_PER_NODE, DEFAULTS.maxPerNode);
    // The default hard cap is the whole shard set: capacity is enforced by the
    // CPU/RAM thresholds and by distributing failover shards over healthy
    // nodes. A single survivor may serve everything if it has capacity.
    const maxPerNode = explicitMax > 0 ? explicitMax : Math.max(1, shardCount);

    // A host whose role is not in the (defaulted) list would silently join the
    // plan and compute a DIFFERENT split than its peers, which makes two nodes
    // fight over the same shard. That only happens with more than three hosts,
    // so say so instead of guessing.
    if (role && !explicitNodes && !parseNodeList(env.SHARD_NODES).includes(String(role).toLowerCase())) {
        console.warn(`[SHARD] NODE_ROLE=${role} is not in the default node list (sn1,sn2,sn3) — set SHARD_NODES on EVERY host (e.g. SHARD_NODES=sn1,sn2,sn3,${String(role).toLowerCase()}) so all hosts agree on the same plan.`);
    }

    const botFailoverEnabled = toBool(env.BOT_FAILOVER_ENABLED, true);
    const failoverEnabled = botFailoverEnabled && toBool(env.SHARD_FAILOVER_ENABLED, DEFAULTS.failoverEnabled);

    return {
        enabled: shardCount > 0,
        shardCount,
        nodes: role && !explicitNodes && !nodes.includes(role) ? [...nodes, role] : nodes,
        strategy,
        reassignPolicy,
        mode,
        // Static assignment is the legacy single-active path: no coordinator,
        // no shared shard table, one node serves everything.
        isStatic: mode === 'static',
        isActiveActive: mode === 'active-active',
        leaseMs,
        heartbeatMs,
        failureTimeoutMs,
        // Backwards-compatible alias used by the status surfaces.
        staleAfterMs: Math.max(leaseMs, failureTimeoutMs),
        recoveryStabilityMs,
        recoveryBatch,
        maxPerNode,
        maxCpuPercent: Math.min(100, toInt(env.SHARD_MAX_CPU_PCT, DEFAULTS.maxCpuPercent)),
        maxRamPercent: Math.min(100, toInt(env.SHARD_MAX_RAM_PCT, DEFAULTS.maxRamPercent)),
        gatewayLostTimeoutMs: Math.max(
            30000,
            toInt(env.SHARD_GATEWAY_LOST_TIMEOUT_MS || env.FAILOVER_GATEWAY_LOST_TIMEOUT_MS, DEFAULTS.gatewayLostTimeoutMs),
        ),
        shardAddDelayMs: toInt(env.SHARD_ADD_DELAY_MS, DEFAULTS.shardAddDelayMs),
        reconcileIntervalMs: Math.max(
            5000,
            toInt(env.SHARD_RECONCILE_INTERVAL_MS, DEFAULTS.reconcileIntervalMs) || heartbeatMs,
        ),
        // A full re-plan (both registry reads + claims) is expensive. It runs
        // every tick while the fleet is churning or the bot is in use, and drops
        // to this cadence on an idle, stable fleet where only the lease renew
        // needs to happen. The lease is still renewed every `reconcileIntervalMs`,
        // so ownership can never lapse between full sweeps.
        fullReconcileIntervalMs: Math.max(
            5000,
            toInt(env.SHARD_FULL_RECONCILE_INTERVAL_MS, DEFAULTS.fullReconcileIntervalMs),
        ),
        degradedGraceMs: Math.max(0, toInt(env.SHARD_DEGRADED_GRACE_MS, DEFAULTS.degradedGraceMs)),
        adoptTimeoutMs: Math.max(1000, toInt(env.SHARD_ADOPT_TIMEOUT_MS, DEFAULTS.adoptTimeoutMs)),
        shardReadyTimeoutMs: Math.max(1000, toInt(env.SHARD_READY_TIMEOUT_MS, DEFAULTS.shardReadyTimeoutMs)),
        adoptMaxFailures: Math.max(1, toInt(env.SHARD_ADOPT_MAX_FAILURES, DEFAULTS.adoptMaxFailures)),
        adoptBackoffMs: Math.max(1000, toInt(env.SHARD_ADOPT_BACKOFF_MS, DEFAULTS.adoptBackoffMs)),
        adoptBackoffMaxMs: Math.max(1000, toInt(env.SHARD_ADOPT_BACKOFF_MAX_MS, DEFAULTS.adoptBackoffMaxMs)),
        restartCooldownMs: Math.max(60000, toInt(env.SHARD_RESTART_COOLDOWN_MS, DEFAULTS.restartCooldownMs)),
        releasedShardCooldownMs: Math.max(60000, toInt(env.SHARD_RELEASED_COOLDOWN_MS, DEFAULTS.releasedShardCooldownMs)),
        // A cheap tick renews at most this often. The loop still ticks quickly
        // (in-memory only) so failover detection is unchanged, but the lease
        // UPDATE is not repeated on every 10s tick.
        renewIntervalMs: (() => {
            const explicit = toInt(env.SHARD_RENEW_INTERVAL_MS, 0);
            const floor = Math.max(5000, Math.floor(leaseMs / 3));
            return Math.min(Math.max(explicit > 0 ? explicit : floor, 5000), Math.max(5000, heartbeatMs));
        })(),
        // A recoverable gateway close is left to discord.js to reconnect. Only
        // after this many consecutive failures (inside the window) does the node
        // release the shard so a healthy peer can take it.
        disconnectFailureThreshold: Math.max(
            1,
            toInt(env.SHARD_RECONNECT_FAILURE_THRESHOLD, DEFAULTS.disconnectFailureThreshold),
        ),
        disconnectFailureWindowMs: Math.max(
            5000,
            toInt(env.SHARD_RECONNECT_FAILURE_WINDOW_MS, Math.max(leaseMs, 60000)),
        ),
        // Every timing value the fleet relies on, plus why a value was adjusted.
        // `reclaimAfterMs` is when a dead node's shard actually becomes
        // claimable: the lease must lapse first, even though the node is
        // declared dead earlier.
        timing: {
            // The ACTUAL heartbeat the fleet publishes (the failover loop), plus
            // the shard-only standby cadence, so a report can never claim 15s
            // while the nodes beat every 30s.
            heartbeatMs: effectiveHeartbeatMs,
            shardHeartbeatMs: heartbeatMs,
            failoverHeartbeatMs,
            failureTimeoutMs,
            leaseMs,
            reconcileIntervalMs: Math.max(
                5000,
                toInt(env.SHARD_RECONCILE_INTERVAL_MS, DEFAULTS.reconcileIntervalMs) || heartbeatMs,
            ),
            fullReconcileIntervalMs: Math.max(
                5000,
                toInt(env.SHARD_FULL_RECONCILE_INTERVAL_MS, DEFAULTS.fullReconcileIntervalMs),
            ),
            disconnectFailureThreshold: Math.max(
                1,
                toInt(env.SHARD_RECONNECT_FAILURE_THRESHOLD, DEFAULTS.disconnectFailureThreshold),
            ),
            recoveryStabilityMs,
            recoveryBatch,
            gatewayLostTimeoutMs: Math.max(
                30000,
                toInt(env.SHARD_GATEWAY_LOST_TIMEOUT_MS || env.FAILOVER_GATEWAY_LOST_TIMEOUT_MS, DEFAULTS.gatewayLostTimeoutMs),
            ),
            reclaimAfterMs: Math.max(leaseMs, failureTimeoutMs),
            warnings: timingWarnings,
        },
        failoverEnabled,
        coordinatorUrl: env.SHARD_COORDINATOR_URL ? String(env.SHARD_COORDINATOR_URL).trim() : null,
        coordinatorToken: env.SHARD_COORDINATOR_TOKEN ? String(env.SHARD_COORDINATOR_TOKEN).trim() : null,
        coordinatorTimeoutMs: toInt(env.SHARD_COORDINATOR_TIMEOUT_MS, DEFAULTS.coordinatorTimeoutMs),
        role,
    };
}

module.exports = {
    resolveShardConfig,
    DEFAULTS,
    MODES,
    REASSIGN_POLICIES,
    parseNodeList,
    toInt,
    toBool,
};
