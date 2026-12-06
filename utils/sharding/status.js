/**
 * Fleet status aggregation — the SINGLE source of truth shared by the Discord
 * `$stats` command and the dashboard stats API/page.
 *
 * Both surfaces call `describeFleet()` with the same rows (`bot_node_status`,
 * `bot_shard_assignment`, `bot_cluster_state`, `bot_shard_transfer`) and
 * therefore cannot disagree about health, role, shard ownership, states or
 * totals.
 *
 * Two axes are deliberately independent:
 *   health  online | degraded | stale | offline | never   (is the process ok?)
 *   role    active | standby                              (is it serving shards?)
 * A healthy node that owns shards is ALWAYS `active`; a node is only `standby`
 * when it owns zero shards, which is the one case where the word is true.
 *
 * `state` is the allocator's six-state vocabulary for the dashboard:
 *   ONLINE | CONNECTING | REBALANCING | DEGRADED | OFFLINE | RECOVERING
 * It is derived from BOTH the process's own report and the liveness evidence —
 * a process that says ONLINE while its heartbeat has lapsed is never shown as
 * online.
 */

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
    offline: 'Offline',
    never: 'No data',
});

const ROLE_LABELS = Object.freeze({ active: 'Active', standby: 'Standby', unknown: 'Unknown' });

const CLUSTER_STATES = Object.freeze(['ONLINE', 'CONNECTING', 'REBALANCING', 'DEGRADED', 'OFFLINE', 'RECOVERING']);
const CLUSTER_STATE_SET = new Set(CLUSTER_STATES);

const STATE_LABELS = Object.freeze({
    ONLINE: 'Online',
    CONNECTING: 'Connecting',
    REBALANCING: 'Rebalancing',
    DEGRADED: 'Degraded',
    OFFLINE: 'Offline',
    RECOVERING: 'Recovering',
});

function healthOf(node, staleAfterMs) {
    if (!node || node.ageMs == null) return { health: 'never', reasons: ['no heartbeat yet'] };
    const age = Number(node.ageMs);
    if (!Number.isFinite(age)) return { health: 'never', reasons: ['no heartbeat yet'] };
    if (age > staleAfterMs) return { health: 'offline', reasons: [`no heartbeat for ${Math.round(age / 1000)}s`] };
    if (age > staleAfterMs / 2) return { health: 'stale', reasons: [`last heartbeat ${Math.round(age / 1000)}s ago`] };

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
 * Resolve the six-state dashboard value. Liveness evidence always wins over a
 * process's own claim: a dead process cannot be ONLINE.
 */
function resolveState({ health, reportedState, rebalancing, recovering, hasShards }) {
    if (health === 'offline' || health === 'never') return 'OFFLINE';
    if (rebalancing) return 'REBALANCING';
    if (recovering) return 'RECOVERING';
    const reported = String(reportedState || '').toUpperCase();
    if (CLUSTER_STATE_SET.has(reported) && reported !== 'OFFLINE') {
        // A stale heartbeat can never be presented as fully online.
        if (health === 'stale' && reported === 'ONLINE') return 'DEGRADED';
        if (!hasShards && reported === 'CONNECTING') return 'ONLINE';
        return reported;
    }
    if (health === 'stale' || health === 'degraded') return 'DEGRADED';
    return hasShards ? 'ONLINE' : 'ONLINE';
}

/**
 * @param {object} input
 * @param {Array} input.nodes          rows from bot_node_status (one per role)
 * @param {Array} input.assignments    rows from bot_shard_assignment
 * @param {Array} [input.clusterStates] rows from bot_cluster_state
 * @param {Array} [input.transfers]    rows from bot_shard_transfer
 * @param {number} input.shardCount
 * @param {number} input.staleAfterMs
 * @returns {object} fleet description consumed by every status surface
 */
function describeFleet({
    nodes = [],
    assignments = [],
    clusterStates = [],
    transfers = [],
    shardCount = 0,
    staleAfterMs = 90000,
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

    const stateByRole = new Map();
    for (const row of clusterStates || []) {
        if (row && row.role) stateByRole.set(String(row.role).toLowerCase(), row);
    }

    const transferByRole = new Map();
    for (const transfer of transfers || []) {
        for (const role of [transfer.fromRole, transfer.toRole]) {
            if (!role) continue;
            const key = String(role).toLowerCase();
            if (!transferByRole.has(key)) transferByRole.set(key, []);
            transferByRole.get(key).push(transfer);
        }
    }

    const roles = [...new Set([...ROLE_ORDER, ...byRole.keys(), ...stateByRole.keys()])];
    const reportedByRole = new Map();
    for (const [role, node] of byRole.entries()) {
        reportedByRole.set(
            role,
            Array.isArray(node.shardIds) ? new Set(node.shardIds.map(Number).filter(Number.isInteger)) : null,
        );
    }

    const ownersFromDb = new Map();
    for (const row of assignments) {
        const shardId = Number(row.shardId);
        if (!Number.isInteger(shardId)) continue;
        const role = String(row.ownerRole).toLowerCase();
        // A lapsed row whose live owner no longer reports the shard is a
        // leftover (e.g. the fleet switched auto -> static, or a release that
        // did not persist). The heartbeat is the truth; keeping the row would
        // show a phantom owner and a false "duplicate ownership".
        const stale = row.ageMs != null && staleAfterMs != null && Number(row.ageMs) > staleAfterMs;
        const reported = reportedByRole.get(role);
        if (stale && reported && !reported.has(shardId)) continue;
        if (!ownersFromDb.has(shardId)) ownersFromDb.set(shardId, []);
        ownersFromDb.get(shardId).push({
            role,
            ageMs: row.ageMs,
            epoch: row.epoch == null ? null : Number(row.epoch),
        });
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
            if (!owners.some(o => o.role === role)) owners.push({ role, ageMs: node.ageMs, epoch: null });
        }
    }

    const clusters = roles.map((role, index) => {
        const node = byRole.get(role) || null;
        const reported = stateByRole.get(role) || null;
        const { health, reasons } = healthOf(node, staleAfterMs);
        const reportedShards = Array.isArray(node?.shardIds) ? node.shardIds.map(Number).filter(Number.isInteger) : [];
        const dbShards = [...ownersFromDb.entries()]
            .filter(([, owners]) => owners.some(o => o.role === role))
            .map(([shardId]) => shardId);
        const shardIds = [...new Set(reportedShards.length ? reportedShards : dbShards)].sort((a, b) => a - b);
        const shardReady = node?.shardReady == null ? null : Number(node.shardReady);
        const shardTotal = node?.shardTotal == null ? shardIds.length : Number(node.shardTotal);
        // ROLE is about serving shards, never about health. A node that has
        // never reported is UNKNOWN — not a standby (it may be serving).
        const role_ = !node ? 'unknown' : (shardIds.length > 0 ? 'active' : 'standby');
        const roleTransfers = transferByRole.get(role) || [];
        const state = resolveState({
            health,
            reportedState: reported?.state,
            rebalancing: roleTransfers.length > 0,
            recovering: String(reported?.state || '').toUpperCase() === 'RECOVERING',
            hasShards: shardIds.length > 0,
        });
        const failover = roleTransfers.map(t => ({
            shardId: t.shardId,
            fromRole: t.fromRole || null,
            toRole: t.toRole || null,
            direction: String(t.toRole).toLowerCase() === role ? 'receiving' : 'releasing',
            phase: t.phase || null,
            epoch: t.epoch == null ? null : Number(t.epoch),
        }));

        return {
            role,
            label: clusterLabel(role, index),
            nodeName: node?.nodeName || reported?.nodeName || null,
            health,
            healthLabel: HEALTH_LABELS[health],
            state,
            stateLabel: STATE_LABELS[state] || state,
            roleLabel: ROLE_LABELS[role_],
            servingRole: role_,
            shardIds,
            shardCount: shardIds.length,
            shardReady,
            shardTotal,
            guildCount: node?.guildCount == null ? null : Number(node.guildCount),
            memberCount: node?.memberCount == null ? null : Number(node.memberCount),
            uptimeSeconds: node?.uptimeSeconds == null ? null : Number(node.uptimeSeconds),
            ramMB: node?.ramMB == null ? null : Number(node.ramMB),
            ramTotalMB: node?.ramTotalMB == null ? null : Number(node.ramTotalMB),
            cpuPercent: node?.cpuPercent == null ? null : Number(node.cpuPercent),
            loadScore: reported?.loadScore == null ? null : Number(reported.loadScore),
            gatewayStatus: reported?.gatewayStatus || (health === 'online' ? 'connected' : 'idle'),
            ownershipEpoch: reported?.ownershipEpoch == null ? null : Number(reported.ownershipEpoch),
            failureCount: reported?.failureCount == null ? 0 : Number(reported.failureCount),
            recoveredAt: reported?.recoveredAt || null,
            failover,
            recovering: state === 'RECOVERING',
            pid: node?.pid ?? null,
            version: node?.version || null,
            ageMs: node?.ageMs == null ? null : Math.round(Number(node.ageMs)),
            lastHeartbeat: node?.lastHeartbeat || null,
            reasons,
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

    // The fleet size is the highest shard id ANY source knows about: the
    // assignment rows, or (in static mode / with no rows) the ids each node
    // reports on its heartbeat. Using only the rows under-counted a static
    // fleet (shard_total is per node, not the fleet size).
    const maxShardId = ownersFromDb.size ? Math.max(...ownersFromDb.keys()) : -1;
    const fleetShards = Math.max(Number(shardCount) || 0, maxShardId + 1);
    const assignedShards = new Set([...ownersFromDb.keys()].filter(id => id >= 0 && id < fleetShards));
    const readyShards = clusters.reduce((sum, c) => sum + (c.shardReady == null ? 0 : Math.min(c.shardReady, c.shardTotal || 0)), 0);

    // Workload distribution: which cluster owns each shard, in shard order.
    // This is what the dashboard's "shard map" renders.
    const distribution = [];
    for (let shardId = 0; shardId < fleetShards; shardId++) {
        const owners = ownersFromDb.get(shardId) || [];
        const owner = owners[0] || null;
        const ownerRole = owner ? owner.role : null;
        const ownerCluster = ownerRole ? clusters.find(c => c.role === ownerRole) : null;
        distribution.push({
            shardId,
            ownerRole,
            ownerLabel: ownerRole ? clusterLabel(ownerRole) : null,
            epoch: owner && owner.epoch != null ? Number(owner.epoch) : null,
            ready: ownerCluster ? (ownerCluster.shardReady != null && ownerCluster.shardReady >= (ownerCluster.shardTotal || 0)) : false,
            duplicate: owners.length > 1,
            unassigned: !ownerRole,
        });
    }

    const online = clusters.filter(c => c.health !== 'offline' && c.health !== 'never');
    const totals = {
        shards: fleetShards,
        shardsAssigned: assignedShards.size,
        shardsReady: Math.min(readyShards, fleetShards),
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
        clustersRebalancing: clusters.filter(c => c.state === 'REBALANCING').length,
        clustersRecovering: clusters.filter(c => c.state === 'RECOVERING').length,
        duplicates: duplicates.length,
        unassignedShards: distribution.filter(d => d.unassigned).length,
    };

    return {
        clusters,
        // `nodes` is kept as an alias: existing API consumers read this field.
        nodes: clusters,
        totals,
        duplicates,
        distribution,
        failover: {
            active: (transfers || []).length > 0,
            transfers: (transfers || []).map(t => ({
                shardId: t.shardId,
                fromRole: t.fromRole || null,
                toRole: t.toRole || null,
                phase: t.phase || null,
                epoch: t.epoch == null ? null : Number(t.epoch),
            })),
        },
        // Missing telemetry is never healthy: an unknown cluster could be the
        // one serving half the fleet.
        healthy: duplicates.length === 0
            && totals.clustersOffline === 0
            && totals.clustersUnknown === 0
            && totals.clustersActive > 0,
        staleAfterMs,
        generatedAt: new Date(now).toISOString(),
    };
}

module.exports = {
    describeFleet,
    clusterLabel,
    resolveState,
    ROLE_ORDER,
    HEALTH_LABELS,
    ROLE_LABELS,
    CLUSTER_STATES,
    STATE_LABELS,
    healthOf,
};
