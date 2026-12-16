/**
 * "Is it safe to restart this node right now?"
 *
 * Restarting a node drops its gateway connections, so the shard coordinator has
 * to absorb its shards. This module answers three questions from the live
 * coordinator snapshot, without touching the database:
 *
 *   1. Is every shard accounted for exactly once (no duplicate owners)?
 *   2. Do the remaining healthy nodes have capacity for this node's shards?
 *   3. Is the node's ownership actually transferable?
 *
 * Node count and shard count are different things: SHARD_NODES=sn1,sn2,sn3 is
 * three nodes, SHARD_COUNT=12 is twelve shards spread over them.
 */

const DEFAULTS = Object.freeze({ maxCpuPercent: 85, maxRamPercent: 85, maxPerNode: 0 });

function numeric(value) {
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

function normalizeSnapshot(snapshot = {}) {
    const assignments = Array.isArray(snapshot.assignments) ? snapshot.assignments : [];
    const nodes = Array.isArray(snapshot.nodes) ? snapshot.nodes : [];
    return { assignments, nodes, shardCount: numeric(snapshot.shardCount) };
}

function ownerOf(assignment) {
    return String(assignment.ownerRole || assignment.owner || '').toLowerCase();
}

/**
 * @param {object} params
 * @param {object} params.snapshot  `shardRuntime.snapshot()` output.
 * @param {string} params.nodeId    node about to restart (sn1/sn2/sn3)
 * @param {number} params.shardCount expected total shard count (SHARD_COUNT)
 */
function preflightShardSafety({
    snapshot, nodeId, shardCount, maxCpuPercent = DEFAULTS.maxCpuPercent,
    maxRamPercent = DEFAULTS.maxRamPercent, maxPerNode = DEFAULTS.maxPerNode,
} = {}) {
    const { assignments, nodes } = normalizeSnapshot(snapshot);
    const target = String(nodeId || '').toLowerCase();
    const expected = numeric(shardCount) || numeric(snapshot && snapshot.shardCount) || 0;
    const reasons = [];

    // A node with sharding disabled owns the whole bot, not a slice: there is
    // nothing to transfer, and the caller handles it as a single-node restart.
    if (!expected) {
        return {
            ok: true, sharding: false, reasons: [], shardsOwned: 0, remainingHealthy: 0,
            transferable: true, duplicateOwners: [], missingShards: [],
        };
    }

    const owners = new Map();
    for (const assignment of assignments) {
        const shardId = numeric(assignment.shardId);
        if (shardId == null) continue;
        const owner = ownerOf(assignment);
        if (!owner) continue;
        if (!owners.has(shardId)) owners.set(shardId, new Set());
        owners.get(shardId).add(owner);
    }
    const duplicateOwners = [...owners.entries()]
        .filter(([, set]) => set.size > 1)
        .map(([shardId, set]) => ({ shardId, owners: [...set] }));
    const missingShards = [];
    for (let shard = 0; shard < expected; shard++) {
        if (!owners.has(shard)) missingShards.push(shard);
    }
    const extraShards = [...owners.keys()].filter(id => id >= expected);

    if (duplicateOwners.length) reasons.push(`duplicate_shard_owners:${duplicateOwners.map(d => d.shardId).join(',')}`);
    if (missingShards.length) reasons.push(`unassigned_shards:${missingShards.join(',')}`);
    if (extraShards.length) reasons.push(`shards_beyond_shard_count:${extraShards.join(',')}`);

    const ownedShards = [...owners.entries()]
        .filter(([, set]) => set.has(target))
        .map(([shardId]) => shardId);
    const remaining = nodes.filter(n => String(n.role || '').toLowerCase() !== target);
    const healthyRemaining = remaining.filter((node) => {
        const ageMs = numeric(node.ageMs);
        if (ageMs != null && ageMs > 90_000) return false;
        if (node.healthy === false) return false;
        if (node.active === false && node.standby === true) return false;
        return true;
    });

    const capacity = healthyRemaining.map((node) => {
        const cpu = numeric(node.cpuPct ?? node.cpuPercent);
        const ram = numeric(node.ramPct ?? node.ramPercent);
        const current = Array.isArray(node.shardIds)
            ? node.shardIds.length
            : (numeric(node.shardCount) || 0);
        const cpuOk = cpu == null || cpu < maxCpuPercent;
        const ramOk = ram == null || ram < maxRamPercent;
        const cap = maxPerNode > 0 ? Math.max(0, maxPerNode - current) : Infinity;
        return { role: String(node.role || '').toLowerCase(), cpuOk, ramOk, headroom: cap, ok: cpuOk && ramOk };
    });
    const headroom = capacity.filter(c => c.ok).reduce((sum, c) => sum + c.headroom, 0);
    const capacityOk = healthyRemaining.length > 0 && (ownedShards.length === 0 || headroom >= ownedShards.length);
    if (!capacityOk) {
        reasons.push(healthyRemaining.length === 0
            ? 'no_healthy_remaining_node'
            : `insufficient_capacity:${ownedShards.length}>${headroom}`);
    }

    return {
        ok: reasons.length === 0,
        sharding: true,
        reasons,
        shardCount: expected,
        shardsOwned: ownedShards.length,
        ownedShards,
        remainingHealthy: healthyRemaining.length,
        capacity,
        capacityOk,
        transferable: reasons.length === 0,
        duplicateOwners,
        missingShards,
        extraShards,
    };
}

module.exports = { preflightShardSafety, DEFAULTS };
