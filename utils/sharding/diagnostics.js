/**
 * Per-shard diagnostics — the answer to "which shard is actually serving?".
 *
 * Node health, shard ownership, gateway connection and READY are four different
 * things and this module reports them separately. It is pure: the caller passes
 * the registry rows, the heartbeat rows and the runtime's gateway state, so the
 * same code produces the `/stats` panel and the audit report.
 *
 * `state` per shard is one of:
 *   ready                owned, connected and Discord sent READY
 *   connected            owned and connected, but not READY yet
 *   owned_not_connected  registry says this node owns it, no gateway session
 *   unassigned           nobody owns it
 *   conflict             two different sources claim it
 *   lease_expired        the owner stopped renewing; claimable
 */

function num(value) {
    if (value == null || value === '') return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

function normalizeRole(role) {
    return String(role || '').trim().toLowerCase() || null;
}

/**
 * @param {object} input
 * @param {Array}  input.assignments  bot_shard_assignment rows
 * @param {Array}  input.nodes        bot_node_status rows
 * @param {object} [input.gateway]    shardId -> { role, connected, ready, lastReadyAt, lastDisconnectReason, reconnectAttempts }
 * @param {number} input.shardCount
 * @param {object} [input.config]     resolveShardConfig() output (timing)
 * @param {Array}  [input.capacityBlocked] [{ shardId, reason }] from the planner
 * @param {number} [input.now]
 */
function auditShards({
    assignments = [],
    nodes = [],
    gateway = {},
    shardCount = 0,
    config = null,
    capacityBlocked = [],
    now = Date.now(),
} = {}) {
    const leaseMs = num(config && config.leaseMs) || 60000;
    const failureTimeoutMs = num(config && config.failureTimeoutMs) || 45000;

    const nodeByRole = new Map();
    for (const row of nodes) {
        const role = normalizeRole(row.role);
        if (role && !nodeByRole.has(role)) nodeByRole.set(role, row);
    }

    const assignmentByShard = new Map();
    const duplicateOwners = [];
    for (const row of assignments) {
        const shardId = Number(row.shardId);
        if (!Number.isInteger(shardId)) continue;
        const ownerRole = normalizeRole(row.ownerRole);
        if (!ownerRole) {
            assignmentByShard.set(shardId, { ...row, ownerRole: null });
            continue;
        }
        if (assignmentByShard.has(shardId) && assignmentByShard.get(shardId).ownerRole
            && assignmentByShard.get(shardId).ownerRole !== ownerRole) {
            duplicateOwners.push({ shardId, roles: [assignmentByShard.get(shardId).ownerRole, ownerRole] });
            continue;
        }
        assignmentByShard.set(shardId, { ...row, ownerRole });
    }

    const blockedByShard = new Map();
    for (const entry of capacityBlocked || []) {
        const shardId = Number(entry.shardId);
        if (Number.isInteger(shardId)) blockedByShard.set(shardId, entry.reason || 'capacity_exhausted');
    }

    // Gateway facts are per-process: a node only knows its own sessions. When
    // the caller supplies none at all, "connected" is UNKNOWN (state `owned`),
    // not false — otherwise every peer's healthy shard would read as not ready
    // in a fleet-wide panel.
    const gatewayObservable = gateway instanceof Map
        ? gateway.size > 0
        : Boolean(gateway && Object.keys(gateway).length > 0);

    const shards = [];
    for (let shardId = 0; shardId < Number(shardCount || 0); shardId++) {
        const row = assignmentByShard.get(shardId) || null;
        const ownerRole = row && row.ownerRole ? row.ownerRole : null;
        const node = ownerRole ? nodeByRole.get(ownerRole) || null : null;
        const ageMs = num(row && row.ageMs);
        const nodeAgeMs = num(node && node.ageMs);
        const nodeAlive = nodeAgeMs != null && nodeAgeMs <= failureTimeoutMs;
        const leaseValid = ageMs != null && ageMs <= leaseMs;
        const gatewayState = gateway[shardId] || gateway[String(shardId)] || null;
        const connected = gatewayState ? Boolean(gatewayState.connected) : false;
        const ready = gatewayState ? Boolean(gatewayState.ready) : false;

        const gatewayKnown = Boolean(gatewayState) || gatewayObservable;
        let state;
        if (!ownerRole) state = 'unassigned';
        else if (!nodeAlive) state = 'owner_offline';
        else if (!leaseValid) state = 'lease_expired';
        else if (!gatewayKnown) state = 'owned';
        else if (!connected) state = 'owned_not_connected';
        else if (!ready) state = 'connected';
        else state = 'ready';

        shards.push({
            shardId,
            ownerRole,
            gatewayKnown,
            ownerNode: row ? row.ownerNode || null : null,
            preferredRole: row ? normalizeRole(row.preferredRole) : null,
            epoch: row ? Number(row.epoch) || 0 : null,
            leaseAgeMs: ageMs,
            leaseValid,
            nodeAlive,
            connected,
            ready,
            state,
            isTemporary: Boolean(ownerRole && row && row.preferredRole && normalizeRole(row.preferredRole) !== ownerRole),
            capacityBlocked: blockedByShard.has(shardId) ? blockedByShard.get(shardId) : null,
            lastReadyAt: gatewayState ? gatewayState.lastReadyAt || null : null,
            lastDisconnectReason: gatewayState ? gatewayState.lastDisconnectReason || null : null,
            reconnectAttempts: gatewayState ? Number(gatewayState.reconnectAttempts) || 0 : 0,
            guildCount: gatewayState && gatewayState.guildCount != null ? Number(gatewayState.guildCount) : null,
        });
    }

    const unassigned = shards.filter(s => s.state === 'unassigned').map(s => s.shardId);
    // `owned` means "owner is healthy but this process cannot see the socket".
    // It is not a fault, so it never counts as not-ready.
    const notReady = shards
        .filter(s => s.state !== 'ready' && s.state !== 'owned')
        .map(s => ({ shardId: s.shardId, state: s.state }));
    const capacityBlockedShards = shards
        .filter(s => s.capacityBlocked)
        .map(s => ({ shardId: s.shardId, reason: s.capacityBlocked }));

    return {
        shards,
        conflicts: duplicateOwners,
        unassigned,
        notReady,
        capacityBlocked: capacityBlockedShards,
        summary: {
            total: Number(shardCount || 0),
            ready: shards.filter(s => s.state === 'ready').length,
            // Shards whose owner is healthy but whose socket is not visible here.
            ownedUnknownGateway: shards.filter(s => s.state === 'owned').length,
            connected: shards.filter(s => s.connected).length,
            owned: shards.filter(s => s.ownerRole).length,
            unassigned: unassigned.length,
            notReady: notReady.length,
            conflicts: duplicateOwners.length,
            capacityBlocked: capacityBlockedShards.length,
            temporary: shards.filter(s => s.isTemporary).length,
            leaseExpired: shards.filter(s => s.state === 'lease_expired').length,
            ownerOffline: shards.filter(s => s.state === 'owner_offline').length,
        },
        generatedAt: new Date(now).toISOString(),
    };
}

/** Per-node shard readiness, so "online" never implies "serving". */
function summarizeNodeReadiness({ nodes = [], gateway = {}, config = null, now = Date.now() } = {}) {
    const failureTimeoutMs = num(config && config.failureTimeoutMs) || 45000;
    return nodes.map(row => {
        const role = normalizeRole(row.role);
        const shardIds = Array.isArray(row.shardIds) ? row.shardIds.map(Number).filter(Number.isInteger) : [];
        const ready = shardIds.filter(id => {
            const state = gateway[id] || gateway[String(id)];
            return state && state.ready;
        }).length;
        const connected = shardIds.filter(id => {
            const state = gateway[id] || gateway[String(id)];
            return state && state.connected;
        }).length;
        const ageMs = num(row.ageMs);
        const heartbeatFresh = ageMs != null && ageMs <= failureTimeoutMs;
        return {
            role,
            online: heartbeatFresh,
            heartbeatAgeMs: ageMs,
            shardIds,
            shardsConnected: connected,
            shardsReady: ready,
            serving: heartbeatFresh && ready > 0,
            // A node can be online with zero ready shards: that is the state
            // that makes guilds look offline while every host is up.
            degraded: heartbeatFresh && ready < shardIds.length,
            lastHeartbeatAt: row.lastHeartbeat || null,
            stableSinceAgeMs: num(row.stableSinceAgeMs),
        };
    });
}

module.exports = { auditShards, summarizeNodeReadiness };
