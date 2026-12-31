/**
 * Fleet status aggregation — the SINGLE source of truth shared by the Discord
 * `$stats` command and the dashboard stats API/page.
 *
 * Both surfaces call `describeFleet()` with the same rows (`bot_node_status` +
 * `bot_shard_assignment`) and therefore cannot disagree about health, role,
 * shard ownership or totals.
 *
 * Two axes are deliberately independent:
 *   health  online | degraded | stale | offline | never   (is the process ok?)
 *   role    active | standby                              (is it serving shards?)
 * A healthy node that owns shards is ALWAYS `active`; a node is only `standby`
 * when it owns zero shards, which is the one case where the word is true.
 *
 * Preferred ownership (the deterministic plan) and temporary ownership (the
 * current owner during a failover) are reported separately. `transferred`
 * shards are the ones whose current owner is not their preferred owner.
 */

const { auditShards, summarizeNodeReadiness } = require('./diagnostics');

const ROLE_ORDER = ['sn1', 'sn2', 'sn3'];

/** User-facing label. Internal role keys (sn1…) stay untouched. */
function clusterLabel(role, index = null) {
    const known = ROLE_ORDER.indexOf(String(role || '').toLowerCase());
    if (known >= 0) return `Cluster ${known + 1}`;
    if (Number.isInteger(index)) return `Cluster ${index + 1}`;
    return String(role || 'Cluster');
}

const HEALTH_LABELS = Object.freeze({
    online: 'Online',
    degraded: 'Degraded',
    stale: 'Stale data',
    recovering: 'Recovering',
    offline: 'Offline',
    never: 'No data',
});

const ROLE_LABELS = Object.freeze({ active: 'Active', standby: 'Standby', unknown: 'Unknown' });

function healthOf(node, staleAfterMs, recoveryStabilityMs = 60000) {
    if (!node || node.ageMs == null) return { health: 'never', reasons: ['no heartbeat yet'] };
    const age = Number(node.ageMs);
    if (!Number.isFinite(age)) return { health: 'never', reasons: ['no heartbeat yet'] };
    if (age > staleAfterMs) return { health: 'offline', reasons: [`no heartbeat for ${Math.round(age / 1000)}s`] };
    if (age > staleAfterMs / 2) return { health: 'stale', reasons: [`last heartbeat ${Math.round(age / 1000)}s ago`] };

    const stableAge = Number(node.stableSinceAgeMs);
    if (Number.isFinite(stableAge) && stableAge >= 0 && stableAge < recoveryStabilityMs) {
        return { health: 'recovering', reasons: [`recovering for ${Math.round(stableAge / 1000)}s`] };
    }

    const assigned = Number(node.shardTotal ?? (node.shardIds || []).length ?? 0);
    // Only judge readiness when the node actually reported it — a pre-upgrade
    // row with no shard_ready column must not read as degraded.
    if (node.shardReady != null && assigned > 0 && Number(node.shardReady) < assigned) {
        return { health: 'degraded', reasons: [`${Number(node.shardReady)}/${assigned} shards ready`] };
    }
    if (node.processHealth && ['dead', 'stopped'].includes(node.processHealth)) {
        return { health: 'offline', reasons: ['process reported dead'] };
    }
    return { health: 'online', reasons: [] };
}

/**
 * @param {object} input
 * @param {Array} input.nodes        rows from bot_node_status (one per role)
 * @param {Array} input.assignments  rows from bot_shard_assignment
 * @param {number} input.shardCount
 * @param {number} input.staleAfterMs
 * @returns {object} fleet description consumed by every status surface
 */
function describeFleet({
    nodes = [],
    assignments = [],
    events = [],
    shardCount = 0,
    staleAfterMs = 90000,
    recoveryStabilityMs = 60000,
    // Per-shard gateway facts (shardId -> { connected, ready, ... }) and the
    // planner's capacity blocks. Both are optional: the dashboard aggregates
    // from the database alone and passes nothing.
    gateway = {},
    capacityBlocked = [],
    now = Date.now(),
} = {}) {
    const byRole = new Map();
    for (const node of nodes) {
        if (!node || !node.role) continue;
        const role = String(node.role).toLowerCase();
        const current = byRole.get(role);
        // Freshest row wins (a pre-upgrade deployment can leave an orphan row).
        if (!current || (Number(node.ageMs) || Infinity) < (Number(current.ageMs) || Infinity)) {
            byRole.set(role, { ...node, role });
        }
    }

    const roles = [...new Set([...ROLE_ORDER, ...byRole.keys()])];
    const ownersFromDb = new Map();
    const preferredByShard = new Map();
    const generationByRole = new Map();
    const recoveryByRole = new Map();
    const reasonByRole = new Map();
    for (const row of assignments) {
        const shardId = Number(row.shardId);
        if (!Number.isInteger(shardId)) continue;
        const ownerRole = String(row.ownerRole || '').toLowerCase();
        const preferredRole = row.preferredRole ? String(row.preferredRole).toLowerCase() : ownerRole;
        if (!ownerRole) {
            // Released row: ownership history (epoch + preferred) is preserved.
            if (preferredRole) preferredByShard.set(shardId, preferredRole);
            continue;
        }
        if (!ownersFromDb.has(shardId)) ownersFromDb.set(shardId, []);
        ownersFromDb.get(shardId).push({ role: ownerRole, ageMs: row.ageMs });
        preferredByShard.set(shardId, preferredRole);
        const generation = Number(row.epoch) || 0;
        generationByRole.set(ownerRole, Math.max(generationByRole.get(ownerRole) || 0, generation));
        if (row.recoveryStatus) recoveryByRole.set(ownerRole, row.recoveryStatus);
        if (row.assignmentReason) reasonByRole.set(ownerRole, row.assignmentReason);
    }
    // The heartbeat publishes each node's shard ids, and not every caller can
    // pass the assignment rows ($stats does not read bot_shard_assignment).
    // Without this every shard reads as unassigned — "0/3 assigned" on a fleet
    // that is fully serving.
    for (const [role, node] of byRole.entries()) {
        const ids = Array.isArray(node.shardIds) ? node.shardIds.map(Number).filter(Number.isInteger) : [];
        for (const shardId of ids) {
            if (!ownersFromDb.has(shardId)) ownersFromDb.set(shardId, []);
            const owners = ownersFromDb.get(shardId);
            if (!owners.some(o => o.role === role)) owners.push({ role, ageMs: node.ageMs });
        }
    }

    const clusters = roles.map((role, index) => {
        const node = byRole.get(role) || null;
        const { health, reasons } = healthOf(node, staleAfterMs, recoveryStabilityMs);
        const reportedShards = Array.isArray(node?.shardIds) ? node.shardIds.map(Number).filter(Number.isInteger) : [];
        const dbShards = [...ownersFromDb.entries()]
            .filter(([, owners]) => owners.some(o => o.role === role))
            .map(([shardId]) => shardId);
        const shardIds = [...new Set(reportedShards.length ? reportedShards : dbShards)].sort((a, b) => a - b);
        const shardReady = node?.shardReady == null ? null : Number(node.shardReady);
        const shardTotal = node?.shardTotal == null ? shardIds.length : Number(node.shardTotal);
        // Preferred vs current ownership. A shard whose preferred owner is not
        // the current owner is a TEMPORARY failover assignment.
        const preferredShards = [...preferredByShard.entries()]
            .filter(([, pref]) => pref === role)
            .map(([shardId]) => shardId)
            .sort((a, b) => a - b);
        const temporaryShards = shardIds
            .filter(shardId => preferredByShard.has(shardId) && preferredByShard.get(shardId) !== role)
            .sort((a, b) => a - b);
        const generations = {};
        for (const shardId of shardIds) {
            const owner = ownersFromDb.get(shardId) || [];
            const mine = owner.find(o => o.role === role);
            const row = assignments.find(a => Number(a.shardId) === shardId && String(a.ownerRole).toLowerCase() === role);
            if (row) generations[shardId] = Number(row.epoch) || 0;
            else if (mine) generations[shardId] = Number(mine.epoch) || 0;
        }
        // ROLE is about serving shards, never about health. A node that has
        // never reported is UNKNOWN — not a standby (it may be serving).
        const role_ = !node ? 'unknown' : (shardIds.length > 0 ? 'active' : 'standby');

        return {
            role,
            label: clusterLabel(role, index),
            nodeName: node?.nodeName || null,
            // The node's own "I serve at least one shard" flag. Used only as
            // corroboration when per-shard readiness is not published.
            active: node?.active == null ? null : Boolean(node.active),
            health,
            healthLabel: HEALTH_LABELS[health],
            roleLabel: ROLE_LABELS[role_],
            servingRole: role_,
            shardIds,
            shardCount: shardIds.length,
            shardReady,
            shardTotal,
            // WHICH shards are READY, when the node published it. Without this a
            // consumer can only report "2/3 ready" and cannot say whether a
            // specific guild's shard is up.
            shardReadyIds: Array.isArray(node?.shardReadyIds)
                ? node.shardReadyIds.map(Number).filter(Number.isInteger).sort((a, b) => a - b)
                : null,
            // The effective failover timing the node is running (null on a
            // pre-upgrade row). The dashboard reports these runtime values.
            timing: node?.timing || null,
            guildCount: node?.guildCount == null ? null : Number(node.guildCount),
            memberCount: node?.memberCount == null ? null : Number(node.memberCount),
            uptimeSeconds: node?.uptimeSeconds == null ? null : Number(node.uptimeSeconds),
            ramMB: node?.ramMB == null ? null : Number(node.ramMB),
            ramTotalMB: node?.ramTotalMB == null ? null : Number(node.ramTotalMB),
            cpuPercent: node?.cpuPercent == null ? null : Number(node.cpuPercent),
            pid: node?.pid ?? null,
            version: node?.version || null,
            ageMs: node?.ageMs == null ? null : Math.round(Number(node.ageMs)),
            lastHeartbeat: node?.lastHeartbeat || null,
            // Preferred / temporary ownership, fencing generation, capacity.
            preferredShards,
            temporaryShards,
            transferredShards: temporaryShards.length,
            isTemporary: temporaryShards.length > 0,
            generation: generationByRole.get(role) || null,
            generations,
            assignmentReason: reasonByRole.get(role) || null,
            recoveryStatus: recoveryByRole.get(role) || null,
            capacity: node?.maxShards == null ? null : Number(node.maxShards),
            globalShardCount: node?.globalShardCount == null ? null : Number(node.globalShardCount),
            recovering: health === 'recovering',
            stableSinceAgeMs: node?.stableSinceAgeMs == null ? null : Math.round(Number(node.stableSinceAgeMs)),
            reasons,
            // Process / gateway / serving are independent facts published by
            // the runtime in `shard_timing.lifecycle`. Pass them through so the
            // guild table can say WHY a guild is offline instead of only that it
            // is ("node idle", "restart required", "adoption unsupported").
            heartbeatIntervalMs: node?.heartbeatIntervalMs == null ? null : Number(node.heartbeatIntervalMs),
            serving: node?.serving === undefined ? null : node.serving,
            idleReason: node?.idleReason || null,
            adoption: node?.adoption || null,
            restart: node?.restart || null,
            processHealth: node?.processHealth || null,
            // Gateway / transfer / guild-cache facts published by the runtime, so
            // every consumer of this aggregation can separate "node up",
            // "shard READY" and "this guild reachable".
            gateway: node?.gateway || null,
            transfers: node?.transfers || null,
            releasedShards: Array.isArray(node?.releasedShards) ? node.releasedShards : null,
            attachedShardIds: node?.attachedShardIds || null,
            guildsAvailable: node?.guildsAvailable == null ? null : Number(node.guildsAvailable),
            guildsUnavailable: node?.guildsUnavailable == null ? null : Number(node.guildsUnavailable),
            unavailableGuildIds: Array.isArray(node?.unavailableGuildIds) ? node.unavailableGuildIds : null,
            guildCountsByShard: node?.guildCountsByShard || null,
            guildSyncAt: node?.guildSyncAt || null,
        };
    });

    // A shard owned by two nodes would double-count its guilds.
    const duplicates = [...ownersFromDb.entries()]
        .filter(([, owners]) => owners.length > 1)
        .map(([shardId, owners]) => ({ shardId, roles: owners.map(o => o.role) }));

    const duplicatedRoles = new Set(duplicates.flatMap(d => d.roles));
    const guildNodes = clusters.filter(c => c.guildCount != null && !duplicatedRoles.has(c.role));
    const guilds = guildNodes.reduce((sum, c) => sum + c.guildCount, 0);
    const members = clusters
        .filter(c => c.memberCount != null && !duplicatedRoles.has(c.role))
        .reduce((sum, c) => sum + c.memberCount, 0);

    const assignedShards = new Set([...ownersFromDb.keys()].filter(id => id >= 0 && id < Math.max(shardCount, 0)));
    const readyShards = clusters.reduce((sum, c) => sum + (c.shardReady == null ? 0 : Math.min(c.shardReady, c.shardTotal || 0)), 0);

    // Per-shard truth: owner, preferred owner, epoch, lease, gateway, READY.
    // `totals.shardsReady` above comes from the heartbeats; this table is the
    // one that can answer "which shard is actually serving this guild".
    const shardAudit = auditShards({
        assignments,
        nodes,
        gateway,
        shardCount,
        capacityBlocked,
        config: { leaseMs: staleAfterMs, failureTimeoutMs: staleAfterMs },
        now,
    });
    const nodeReadiness = summarizeNodeReadiness({
        nodes,
        gateway,
        config: { failureTimeoutMs: staleAfterMs },
        now,
    });

    const online = clusters.filter(c => c.health !== 'offline' && c.health !== 'never');
    const totals = {
        shards: shardCount,
        shardsAssigned: assignedShards.size,
        shardsReady: Math.min(readyShards, shardCount),
        guilds,
        // Only trustworthy when no shard is double-owned AND every serving
        // cluster reported a guild count — a partial sum must never be shown as
        // the fleet total.
        guildsReliable: duplicates.length === 0
            && clusters.some(c => c.servingRole === 'active')
            && clusters.filter(c => c.servingRole === 'active').every(c => c.guildCount != null),
        members,
        clusters: clusters.length,
        clustersOnline: online.length,
        clustersHealthy: clusters.filter(c => c.health === 'online').length,
        clustersActive: clusters.filter(c => c.servingRole === 'active').length,
        clustersStandby: clusters.filter(c => c.servingRole === 'standby').length,
        clustersOffline: clusters.filter(c => c.health === 'offline').length,
        clustersUnknown: clusters.filter(c => c.health === 'never').length,
        clustersStale: clusters.filter(c => c.health === 'stale').length,
        clustersRecovering: clusters.filter(c => c.health === 'recovering').length,
        duplicates: duplicates.length,
        transferred: clusters.reduce((sum, c) => sum + c.transferredShards, 0),
        temporaryShards: clusters.reduce((sum, c) => sum + c.transferredShards, 0),
        preferredAssigned: preferredByShard.size,
        failoverEvents: (events || []).filter(e => e.type === 'failover').length,
        recoveryEvents: (events || []).filter(e => e.type === 'recovery').length,
        capacityEvents: (events || []).filter(e => e.type === 'capacity_exhausted').length,
        events: (events || []).slice(0, 50),
        // Shard-level truth, separate from node health.
        shardsNotReady: shardAudit.summary.notReady,
        shardsUnassigned: shardAudit.summary.unassigned,
        shardsTemporary: shardAudit.summary.temporary,
        shardConflicts: shardAudit.summary.conflicts,
        shardsCapacityBlocked: shardAudit.summary.capacityBlocked,
        shardsLeaseExpired: shardAudit.summary.leaseExpired,
    };

    return {
        clusters,
        // `nodes` is kept as an alias: existing API consumers read this field.
        nodes: clusters,
        totals,
        // Per-shard ownership/readiness and per-node readiness. A node can be
        // `online` and still have `shardsReady: 0` — that is the state that
        // makes the bot look offline in some guilds.
        shards: shardAudit.shards,
        shardAudit: {
            summary: shardAudit.summary,
            unassigned: shardAudit.unassigned,
            notReady: shardAudit.notReady,
            conflicts: shardAudit.conflicts,
            capacityBlocked: shardAudit.capacityBlocked,
        },
        nodeReadiness,
        duplicates,
        // Missing telemetry is never healthy: an unknown cluster could be the
        // one serving half the fleet.
        healthy: duplicates.length === 0
            && totals.clustersOffline === 0
            && totals.clustersUnknown === 0
            && totals.clustersActive > 0,
        // The first node that published its effective timing (all nodes run the
        // same config; a disagreement is itself worth showing). Null on a
        // pre-upgrade fleet.
        timing: clusters.find(c => c.timing)?.timing || null,
        staleAfterMs,
        generatedAt: new Date(now).toISOString(),
    };
}

module.exports = { describeFleet, clusterLabel, ROLE_ORDER, HEALTH_LABELS, ROLE_LABELS, healthOf };
