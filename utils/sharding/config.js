/**
 * Active-active sharding configuration.
 *
 * Three nodes run the bot at the same time, each owning a disjoint slice of
 * the shard set. Everything that decides *which* shards a node runs is
 * environment driven; nothing about a specific deployment is hardcoded.
 */

const DEFAULTS = Object.freeze({
    shardCount: 0,
    nodes: ['sn1', 'sn2', 'sn3'],
    strategy: 'balanced',
    leaseMs: 90000,
    heartbeatMs: 30000,
    coordinatorUrl: null,
    coordinatorToken: null,
    coordinatorTimeoutMs: 4000,
    maxPerNode: 0,
    // 'auto'    = the capacity-aware dynamic allocator (default): all clusters
    //             participate, failures are absorbed automatically, recovered
    //             clusters rejoin gradually.
    // 'static'  = each host serves the shards its NODE_ROLE owns, computed
    //             locally from SHARD_COUNT + SHARD_NODES. No database, no
    //             claim, no negotiation — the ROLLBACK switch.
    // 'dynamic' = the legacy claim-based coordinator (bot_shard_assignment).
    mode: 'auto',
});

const MODES = ['auto', 'dynamic', 'static'];

function toInt(value, fallback) {
    const n = Number.parseInt(value, 10);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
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
    const rawMode = String(env.SHARD_MODE || DEFAULTS.mode).trim().toLowerCase();
    const mode = MODES.includes(rawMode) ? rawMode : DEFAULTS.mode;
    // Fast-failover profile: shorter heartbeat + lease + offline window. It
    // costs more heartbeat writes (Neon wake-ups), so it is opt-in.
    const fastFailover = String(env.SHARD_FAST_FAILOVER || '').trim().toLowerCase() === 'true';
    const leaseMs = toInt(env.SHARD_LEASE_MS, fastFailover ? 45000 : DEFAULTS.leaseMs);
    const heartbeatMs = toInt(env.SHARD_HEARTBEAT_INTERVAL_MS, fastFailover ? 15000 : DEFAULTS.heartbeatMs);
    const explicitMax = toInt(env.SHARD_MAX_PER_NODE, DEFAULTS.maxPerNode);
    const liveNodes = Math.max(1, nodes.length);
    const maxPerNode = explicitMax > 0 ? explicitMax : Math.max(1, Math.ceil(shardCount / liveNodes) + 1);

    // A host whose role is not in the (defaulted) list would silently join the
    // plan and compute a DIFFERENT split than its peers, which makes two nodes
    // fight over the same shard. That only happens with more than three hosts,
    // so say so instead of guessing.
    // A failure can only be spread across survivors if a node owns more than
    // one shard. Say so once, at boot, instead of letting an operator assume a
    // dead node's servers will be split.
    if (env === process.env && shardCount > 0 && nodes.length > 0 && shardCount < nodes.length * 2) {
        console.warn(
            `[SHARD] SHARD_COUNT=${shardCount} across ${nodes.length} clusters: a failed cluster's shard(s) cannot be spread across the survivors `
            + `(each shard moves as a whole). Set SHARD_COUNT to at least ${nodes.length * 2} — ideally ${nodes.length * 4} — `
            + 'so a dead node\'s servers are distributed across the remaining clusters.',
        );
    }

    if (role && !explicitNodes && !parseNodeList(env.SHARD_NODES).includes(String(role).toLowerCase())) {
        console.warn(`[SHARD] NODE_ROLE=${role} is not in the default node list (sn1,sn2,sn3) — set SHARD_NODES on EVERY host (e.g. SHARD_NODES=sn1,sn2,sn3,${String(role).toLowerCase()}) so all hosts agree on the same plan.`);
    }

    return {
        enabled: shardCount > 0,
        shardCount,
        nodes: role && !explicitNodes && !nodes.includes(role) ? [...nodes, role] : nodes,
        strategy,
        mode,
        fastFailover,
        // Static assignment is derived from the env on every host, so no shared
        // table has to be reachable for a node to serve.
        isStatic: mode === 'static',
        isAuto: mode === 'auto',
        leaseMs,
        heartbeatMs,
        // A shard is claimable once its owner has not renewed for this long.
        // Three missed heartbeats by default: slow enough that a brief blip
        // never moves shards, fast enough that a dead node is covered quickly.
        staleAfterMs: Math.max(leaseMs, heartbeatMs * 3),
        maxPerNode,
        // `auto` derives capacity per eligible cluster; an explicit
        // SHARD_MAX_PER_NODE still caps every cluster (capacity exhaustion is
        // reported instead of overloaded).
        maxPerNodeExplicit: explicitMax > 0 ? explicitMax : 0,
        coordinatorUrl: env.SHARD_COORDINATOR_URL ? String(env.SHARD_COORDINATOR_URL).trim() : null,
        coordinatorToken: env.SHARD_COORDINATOR_TOKEN ? String(env.SHARD_COORDINATOR_TOKEN).trim() : null,
        coordinatorTimeoutMs: toInt(env.SHARD_COORDINATOR_TIMEOUT_MS, DEFAULTS.coordinatorTimeoutMs),
        role,
    };
}

module.exports = { resolveShardConfig, DEFAULTS, parseNodeList };
