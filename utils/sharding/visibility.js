/**
 * Guild visibility audit — pure, deterministic, no I/O.
 *
 * "The bot looks offline in some servers" is almost never one problem, so this
 * module keeps the four independent facts apart for every guild:
 *
 *   node online   → the process heartbeats
 *   shard owned   → the registry says one node owns the guild's shard
 *   gateway open  → that node has a WebSocket session for the shard
 *   shard READY   → Discord accepted the Identify and sent READY
 *
 * A guild is only reachable when ALL of them hold. An empty local guild cache
 * is not evidence that a guild is offline: the guild may simply live on a shard
 * this node does not serve.
 */

/** Discord's own mapping: shard_id = (guild_id >> 22) % shard_count. */
function shardIdFor(guildId, shardCount) {
    const count = Number(shardCount);
    if (!Number.isInteger(count) || count <= 0) return null;
    let id;
    try {
        id = BigInt(String(guildId).trim());
    } catch (_) {
        return null;
    }
    if (id < 0n) return null;
    return Number((id >> 22n) % BigInt(count));
}

/**
 * @param {object} input
 * @param {Array}  input.observations [{ role, shardIds, guildIds }] one per node
 * @param {number} input.shardCount
 * @param {Map|object} [input.ownersByShard] shardId -> role (current owner)
 * @param {Map|object} [input.gatewayByShard] shardId -> { connected, ready, role }
 * @param {Array<string>} [input.expectedGuildIds] guilds that must be reachable
 * @returns {object} audit
 */
function auditGuilds({
    observations = [],
    shardCount = 0,
    ownersByShard = new Map(),
    gatewayByShard = new Map(),
    expectedGuildIds = [],
} = {}) {
    const ownerLookup = (shardId) => {
        if (ownersByShard instanceof Map) return ownersByShard.get(shardId) || null;
        return ownersByShard ? ownersByShard[shardId] || null : null;
    };
    const gatewayLookup = (shardId) => {
        if (gatewayByShard instanceof Map) return gatewayByShard.get(shardId) || null;
        return gatewayByShard ? gatewayByShard[shardId] || null : null;
    };

    const byShard = new Map();
    for (let shardId = 0; shardId < Number(shardCount || 0); shardId++) {
        byShard.set(shardId, { shardId, roles: [], guildIds: [] });
    }
    const seenGuilds = new Map();
    const duplicates = [];
    for (const observation of observations) {
        const role = String(observation.role || '').toLowerCase() || null;
        const shardIds = Array.isArray(observation.shardIds)
            ? observation.shardIds.map(Number).filter(Number.isInteger)
            : [];
        for (const shardId of shardIds) {
            if (!byShard.has(shardId)) byShard.set(shardId, { shardId, roles: [], guildIds: [] });
            const entry = byShard.get(shardId);
            if (role && !entry.roles.includes(role)) entry.roles.push(role);
        }
        for (const guildId of observation.guildIds || []) {
            const id = String(guildId);
            const shardId = shardIdFor(id, shardCount);
            const entry = shardId == null ? null : byShard.get(shardId);
            if (entry && !entry.guildIds.includes(id)) entry.guildIds.push(id);
            if (!seenGuilds.has(id)) seenGuilds.set(id, []);
            const where = seenGuilds.get(id);
            if (role && !where.includes(role)) where.push(role);
        }
    }
    for (const [guildId, roles] of seenGuilds) {
        if (roles.length > 1) duplicates.push({ guildId, roles });
    }

    const shards = [...byShard.values()]
        .sort((a, b) => a.shardId - b.shardId)
        .map(entry => {
            const owner = ownerLookup(entry.shardId);
            const gateway = gatewayLookup(entry.shardId) || null;
            return {
                shardId: entry.shardId,
                ownerRole: owner || (entry.roles.length === 1 ? entry.roles[0] : null),
                observedRoles: entry.roles,
                guildCount: entry.guildIds.length,
                guildIds: entry.guildIds,
                connected: gateway ? Boolean(gateway.connected) : null,
                ready: gateway ? Boolean(gateway.ready) : null,
            };
        });

    const expected = (expectedGuildIds || []).map(String);
    const missing = expected
        .filter(guildId => !seenGuilds.has(guildId))
        .map(guildId => ({
            guildId,
            shardId: shardIdFor(guildId, shardCount),
        }));

    const totals = {
        shards: Number(shardCount || 0),
        shardsObserved: shards.filter(s => s.observedRoles.length > 0).length,
        shardsReady: shards.filter(s => s.ready === true).length,
        shardsConnected: shards.filter(s => s.connected === true).length,
        uniqueGuilds: seenGuilds.size,
        duplicateGuilds: duplicates.length,
        expectedGuilds: expected.length,
        missingGuilds: missing.length,
    };

    return { shards, totals, duplicates, missing };
}

/**
 * Explain one guild: which shard it lives on, who owns that shard and whether
 * that node's gateway is actually serving it.
 */
function describeGuild(guildId, { shardCount = 0, ownersByShard = new Map(), gatewayByShard = new Map(), nodes = [] } = {}) {
    const shardId = shardIdFor(guildId, shardCount);
    if (shardId == null) return { guildId: String(guildId), shardId: null, reason: 'invalid_guild_id' };
    const owner = ownersByShard instanceof Map ? ownersByShard.get(shardId) : ownersByShard?.[shardId];
    const gateway = gatewayByShard instanceof Map ? gatewayByShard.get(shardId) : gatewayByShard?.[shardId];
    const node = nodes.find(row => String(row.role).toLowerCase() === String(owner || '').toLowerCase()) || null;
    const nodeOnline = node ? node.ageMs != null && node.ageMs <= 60000 : false;
    const states = {
        shardId,
        ownerRole: owner || null,
        nodeOnline,
        gatewayConnected: gateway ? Boolean(gateway.connected) : null,
        shardReady: gateway ? Boolean(gateway.ready) : null,
        available: Boolean(owner) && nodeOnline && Boolean(gateway && gateway.connected && gateway.ready),
    };
    if (!owner) states.reason = 'shard_unowned';
    else if (!nodeOnline) states.reason = 'owner_node_offline';
    else if (!gateway || !gateway.connected) states.reason = 'gateway_not_connected';
    else if (!gateway.ready) states.reason = 'shard_not_ready';
    return states;
}

module.exports = { shardIdFor, auditGuilds, describeGuild };
