/**
 * Guild reachability + per-node guild accounting — pure, deterministic, no I/O.
 *
 * A guild is reachable only when ALL of these hold:
 *   1. the guild maps to a shard (`shard_id = (guild_id >> 22) % SHARD_COUNT`),
 *   2. the registry says one node owns that shard,
 *   3. that node is heartbeating (fresh, not dead),
 *   4. that node's gateway reports the shard READY.
 *
 * Node health alone is NOT evidence that every guild it owns is online: a node
 * can be online with 0/3 shards READY, and that is exactly the state where
 * Discord shows the bot as online while commands do not respond in the guilds
 * on the unready shard.
 *
 * The dashboard is a separate process with no gateway, so it classifies from the
 * heartbeat rows (`bot_node_status`: shard_ids / shard_ready / shard_ready_ids)
 * plus the ownership registry (`bot_shard_assignment`). A missing fact is
 * reported as `unknown`, never as `offline`: absence of telemetry is not
 * evidence that a guild is down.
 */

const { shardIdFor } = require('./visibility');

const ROLE_ORDER = ['sn1', 'sn2', 'sn3'];

function normalizeRole(role) {
    return String(role || '').trim().toLowerCase() || null;
}

function num(value) {
    if (value == null || value === '') return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

function toShardList(value) {
    if (!Array.isArray(value)) return [];
    return value.map(Number).filter(Number.isInteger);
}

/** Freshest row per role wins (a pre-upgrade deployment can leave an orphan). */
function indexNodes(nodes = []) {
    const byRole = new Map();
    for (const row of nodes || []) {
        const role = normalizeRole(row && row.role);
        if (!role) continue;
        const current = byRole.get(role);
        const age = num(row.ageMs);
        if (!current || (age == null ? Infinity : age) < (num(current.ageMs) == null ? Infinity : num(current.ageMs))) {
            byRole.set(role, { ...row, role });
        }
    }
    return byRole;
}

/**
 * `online | stale | offline | never`.
 * A STALE heartbeat is still online (its data is merely late); it is not an
 * outage. Only an age beyond the failure timeout is `offline`.
 */
function nodeHealth(node, { failureTimeoutMs = 60000, heartbeatMisses = 3 } = {}) {
    if (!node) return 'never';
    const age = num(node.ageMs);
    if (age == null) return 'never';
    // Judge staleness against the cadence the node PUBLISHES, not a fixed
    // constant. A node that legitimately heartbeat every 30s must not be
    // declared offline after one late beat just because the reader assumed a
    // 15s cadence; `heartbeatMisses` consecutive missed beats are required.
    const interval = num(node.heartbeatIntervalMs);
    const timeout = Math.max(failureTimeoutMs, interval ? interval * Math.max(1, heartbeatMisses) : 0);
    if (age > timeout) return 'offline';
    if (node.processHealth && ['dead', 'stopped'].includes(node.processHealth)) return 'offline';
    if (age > timeout / 2) return 'stale';
    return 'online';
}

/**
 * Is one shard READY on the node that owns it?
 *   true  the node explicitly reported this shard id as READY
 *   false the node owns the shard but it is not READY
 *   null  the node did not publish enough information to decide
 *
 * `shard_ready_ids` is authoritative when present (even an empty array means
 * "nothing is ready"). The legacy `shard_ready` count is only used as a
 * fallback, and only says "all ready" when the ready count covers every owned
 * shard — a partial count cannot identify WHICH shard is down.
 */
function shardReadiness(node, shardId) {
    if (!node) return null;
    if (Array.isArray(node.shardReadyIds)) {
        return toShardList(node.shardReadyIds).includes(Number(shardId));
    }
    const owned = toShardList(node.shardIds);
    if (owned.length && !owned.includes(Number(shardId))) return false;
    const ready = num(node.shardReady);
    const total = num(node.shardTotal);
    if (ready == null) return null;
    if (total != null && total > 0) {
        if (ready >= total) return true;
        return ready > 0 ? null : false;
    }
    return ready > 0 ? null : false;
}

/**
 * Current owner per shard. The registry wins; a node's published `shard_ids`
 * fills gaps when the assignment rows are unavailable (e.g. the dashboard read
 * failed but the heartbeats are fine).
 */
function buildOwnership({ assignments = [], nodes = new Map() } = {}) {
    const ownerByShard = new Map();
    const duplicates = [];
    for (const row of assignments || []) {
        const shardId = Number(row && row.shardId);
        if (!Number.isInteger(shardId)) continue;
        const role = normalizeRole(row.ownerRole);
        if (!role) continue;
        const existing = ownerByShard.get(shardId);
        if (existing && existing.role !== role) {
            duplicates.push({ shardId, roles: [existing.role, role] });
            continue;
        }
        ownerByShard.set(shardId, {
            shardId,
            role,
            source: 'assignment',
            leaseAgeMs: num(row.ageMs),
            epoch: num(row.epoch),
            preferredRole: normalizeRole(row.preferredRole) || role,
            assignmentReason: row.assignmentReason || null,
            recoveryStatus: row.recoveryStatus || null,
        });
    }
    for (const [role, node] of nodes.entries()) {
        for (const shardId of toShardList(node.shardIds)) {
            if (ownerByShard.has(shardId)) continue;
            ownerByShard.set(shardId, {
                shardId,
                role,
                source: 'heartbeat',
                leaseAgeMs: null,
                epoch: null,
                preferredRole: role,
                assignmentReason: null,
                recoveryStatus: null,
            });
        }
    }
    return { ownerByShard, duplicates };
}

/**
 * Fallback evidence when a node has not published per-shard readiness.
 *
 * The node's own guild cache is written from `client.guilds.cache.size` on the
 * same heartbeat. If it holds at least as many guilds as the registry assigns
 * to that node, the gateway delivered every one of them — so the guilds are
 * reachable even though we cannot see WHICH shard is READY. This is an
 * INFERENCE (`guild_cache_complete`), never reported as a direct observation,
 * and it is refused when the node says it is not serving or the cache is short.
 */
function guildCacheComplete(node, assignedGuildCount, shardId = null, shardAssignedCount = null) {
    if (!node) return false;
    if (node.active === false) return false;
    // The runtime published "not serving" (no gateway session at all): a full
    // guild cache is then not evidence of reachability.
    if (node.serving === false) return false;
    // Strongest evidence available: the node published how many guilds it holds
    // PER SHARD. If that count matches what the registry assigns to the shard,
    // the gateway delivered every guild on it — a node-wide total can be right
    // while one shard is missing guilds.
    const byShard = node.guildCountsByShard;
    if (byShard && shardId != null && shardAssignedCount != null) {
        const cachedForShard = num(byShard[shardId] != null ? byShard[shardId] : byShard[String(shardId)]);
        if (cachedForShard != null && shardAssignedCount > 0) return cachedForShard >= shardAssignedCount;
    }
    const cached = num(node.guildCount);
    const assigned = num(assignedGuildCount);
    if (cached == null || assigned == null || assigned <= 0) return false;
    return cached >= assigned;
}

const toIdList = (value) => {
    if (!value) return null;
    const raw = value instanceof Set ? [...value] : (Array.isArray(value) ? value : null);
    if (!raw) return null;
    return new Set(raw.map(String));
};

/**
 * Guilds the owner's runtime says Discord has NOT delivered to it.
 * A `null` means the node published nothing (older build) — never "none".
 */
function unavailableGuilds(node) {
    if (!node) return null;
    return toIdList(node.unavailableGuildIds);
}

/** Shards the owner is still transferring in (claimed, not yet READY). */
function pendingTransfersFor(node) {
    if (!node || !node.transfers) return null;
    const list = Array.isArray(node.transfers.pendingShardIds)
        ? node.transfers.pendingShardIds
        : (Array.isArray(node.transfers.pending) ? node.transfers.pending.map(t => t && t.shardId) : null);
    if (!list) return null;
    return new Set(list.map(Number).filter(Number.isInteger));
}

/**
 * Classify one guild.
 *
 * status: online | offline | unknown
 * reason: ready | guild_cache_complete | owner_offline | shard_not_ready |
 *         shard_unowned | shard_readiness_unknown | shard_count_unknown |
 *         invalid_guild_id
 */
function classifyGuild(guildId, {
    shardCount = 0,
    nodes = new Map(),
    ownerByShard = new Map(),
    assignedGuildCounts = null,
    failureTimeoutMs = 45000,
    // TRUE when the caller loaded the full assignment table, so "no owner" is a
    // fact (nobody serves the guild) rather than missing data.
    ownershipKnown = false,
} = {}) {
    const id = String(guildId);
    const shardId = shardIdFor(id, shardCount);
    if (shardId == null) {
        return {
            guildId: id, shardId: null, ownerRole: null, nodeHealth: 'unknown',
            status: 'unknown', online: null, ready: null, reason: 'shard_count_unknown',
        };
    }
    const owner = ownerByShard.get(shardId) || null;
    if (!owner) {
        // No node owns this shard. When the caller loaded the full assignment
        // table that is a FACT — nobody serves the guild, so it is offline (with
        // an actionable reason) rather than "unknown". Without the registry (an
        // empty assignment list) it stays unknown: missing data is not an outage.
        const known = ownershipKnown === true;
        return {
            guildId: id, shardId, ownerRole: null, nodeHealth: 'unknown',
            status: known ? 'offline' : 'unknown',
            online: known ? false : null,
            ready: null,
            reason: 'shard_unowned',
            confidence: known ? 'observed' : 'unknown',
        };
    }
    const node = nodes.get(owner.role) || null;
    const health = nodeHealth(node, { failureTimeoutMs });
    const ready = shardReadiness(node, shardId);
    // `serving` is the runtime's own answer ("does this process hold a gateway
    // session for an owned shard?"). Only an explicitly published `false` is
    // used; `null` means an older build that never reported it.
    const nodeServing = node && node.serving !== undefined ? node.serving : null;
    const base = { guildId: id, shardId, ownerRole: owner.role, nodeHealth: health, ready, nodeServing };

    if (health === 'never' || health === 'offline') {
        return { ...base, status: 'offline', online: false, reason: 'owner_offline' };
    }
    // The owner's own cache says Discord has not delivered this guild (an outage,
    // or GUILD_CREATE with `unavailable: true`). A READY shard does not make an
    // unavailable guild reachable, so this is checked before the online path.
    const unavailable = unavailableGuilds(node);
    if (unavailable && unavailable.has(id)) {
        return {
            ...base, status: 'offline', online: false,
            reason: 'guild_unavailable', confidence: 'observed',
        };
    }
    if (ready === true) {
        return { ...base, status: 'online', online: true, reason: 'ready', confidence: 'observed' };
    }
    const pending = pendingTransfersFor(node);
    if (pending && pending.has(Number(shardId))) {
        // Ownership was transferred to this node but Discord has not confirmed
        // READY yet: the transfer is in progress, NOT a completed failover. This
        // is checked before `shard_not_ready` because "still transferring" is a
        // different diagnosis (and a different fix) from "the shard is dead".
        return {
            ...base, status: 'offline', online: false,
            reason: 'shard_transfer_pending', confidence: 'observed',
        };
    }
    if (ready === false) {
        return { ...base, status: 'offline', online: false, reason: 'shard_not_ready', confidence: 'observed' };
    }
    if (ready == null && nodeServing === false) {
        // The owner is alive and the registry says it owns the shard, but its
        // runtime says it has no gateway session at all. Database ownership is
        // not service: report the guild offline with the runtime reason instead
        // of inferring it is online from a complete guild cache.
        return { ...base, status: 'offline', online: false, reason: 'node_not_serving', confidence: 'observed' };
    }
    if (ready == null) {
        // The owner is alive but did not publish which shard is ready. Its
        // complete guild cache is corroborating evidence; without it this is
        // missing information, not proof of a fault.
        const assigned = assignedGuildCounts instanceof Map
            ? assignedGuildCounts.get(owner.role)
            : null;
        const shardAssigned = assignedGuildCounts instanceof Map && assignedGuildCounts.byShard
            ? assignedGuildCounts.byShard.get(Number(shardId))
            : null;
        if (guildCacheComplete(node, assigned, shardId, shardAssigned)) {
            return {
                ...base, status: 'online', online: true,
                reason: 'guild_cache_complete', confidence: 'inferred',
            };
        }
        return { ...base, status: 'unknown', online: null, reason: 'shard_readiness_unknown' };
    }
    return { ...base, status: 'unknown', online: null, reason: 'shard_readiness_unknown' };
}

/** Guilds per owner role, for the cache-completeness fallback. */
function assignedCountsByRole(guildIds, { shardCount, ownerByShard }) {
    const counts = new Map();
    const byShard = new Map();
    for (const guildId of guildIds || []) {
        const shardId = shardIdFor(String(guildId), shardCount);
        const owner = shardId == null ? null : ownerByShard.get(shardId);
        if (!owner) continue;
        counts.set(owner.role, (counts.get(owner.role) || 0) + 1);
        if (shardId != null) byShard.set(shardId, (byShard.get(shardId) || 0) + 1);
    }
    // Attached as a property so existing callers (which use it as a Map) keep
    // working; the per-shard counts are only needed for the cache inference.
    counts.byShard = byShard;
    return counts;
}

function classifyGuilds({ guildIds = [], ...ctx } = {}) {
    const nodes = ctx.nodes instanceof Map ? ctx.nodes : indexNodes(ctx.nodes);
    const { ownerByShard, duplicates } = ctx.ownerByShard
        ? { ownerByShard: ctx.ownerByShard, duplicates: [] }
        : buildOwnership({ assignments: ctx.assignments, nodes });
    const assignedGuildCounts = assignedCountsByRole(guildIds, { shardCount: ctx.shardCount, ownerByShard });
    const rows = (guildIds || []).map(guildId => classifyGuild(guildId, {
        ...ctx, nodes, ownerByShard, assignedGuildCounts,
    }));
    return { guilds: rows, ownerByShard, duplicates };
}

/**
 * Per-node accounting for the dashboard diagnostics table.
 *
 * `reported` (optional) is a Map of guildId -> the presence the dashboard
 * currently displays. When supplied together with `actualMemberIds`, the report
 * counts guilds the dashboard wrongly shows as "not added" (the offline-list
 * bug) — that is the only honest definition of a misclassification.
 */
function buildNodeGuildReport({
    nodes = [],
    assignments = [],
    guilds = [],
    shardCount = 0,
    failureTimeoutMs = 45000,
    recoveryStabilityMs = 60000,
    lease = null,
    reported = null,
    actualMemberIds = null,
} = {}) {
    const byRole = nodes instanceof Map ? nodes : indexNodes(nodes);
    const { ownerByShard, duplicates } = buildOwnership({ assignments, nodes: byRole });
    // A full assignment table means "unowned" is a real answer, not missing data.
    const ownershipKnown = Array.isArray(assignments) && assignments.length > 0;
    const actualMembers = actualMemberIds ? new Set([...actualMemberIds].map(String)) : null;
    const assignedGuildCounts = assignedCountsByRole(
        (guilds || []).map(entry => String(typeof entry === 'object' && entry !== null ? entry.id : entry)),
        { shardCount, ownerByShard },
    );

    const classified = (guilds || []).map(entry => {
        const guildId = String(typeof entry === 'object' && entry !== null ? entry.id : entry);
        const result = classifyGuild(guildId, {
            shardCount, nodes: byRole, ownerByShard, assignedGuildCounts, failureTimeoutMs, ownershipKnown,
        });
        const reportedValue = reported instanceof Map
            ? reported.get(guildId)
            : (reported ? reported[guildId] : undefined);
        const actual = actualMembers ? actualMembers.has(guildId) : undefined;
        const ownerNode = result.ownerRole ? byRole.get(result.ownerRole) || null : null;
        const ownerShard = ownerNode && Array.isArray(ownerNode.gatewayShards)
            ? ownerNode.gatewayShards.find(row => Number(row.shardId) === Number(result.shardId)) || null
            : null;
        return {
            ...result,
            // Per-guild diagnostics: who is responsible, and the freshest fact
            // that explains the state, so an offline guild can be traced to its
            // node + shard without guessing.
            ownerNodeName: ownerNode ? ownerNode.nodeName || null : null,
            nodeLastHeartbeatAgeMs: ownerNode ? num(ownerNode.ageMs) : null,
            shardReadyAt: ownerShard ? ownerShard.readyAt || ownerShard.lastReadyAt || null : null,
            shardStatus: ownerShard ? (ownerShard.wrapperStatus || ownerShard.socketStatus || null) : null,
            reportedPresent: reportedValue === undefined ? null : Boolean(reportedValue),
            actualMember: actual === undefined ? null : actual,
            // The dashboard's presence answer disagreed with the bot's actual
            // membership. Only defined when both inputs were supplied.
            incorrect: (reportedValue === undefined || actual === undefined)
                ? null
                : Boolean(reportedValue) !== Boolean(actual),
        };
    });

    const roles = [...new Set([...ROLE_ORDER, ...byRole.keys(), ...[...ownerByShard.values()].map(o => o.role)])];
    const reports = roles.map(role => {
        const node = byRole.get(role) || null;
        const health = nodeHealth(node, { failureTimeoutMs });
        const ownedFromRegistry = [...ownerByShard.values()].filter(o => o.role === role).map(o => o.shardId);
        const ownedShards = [...new Set(ownedFromRegistry)].sort((a, b) => a - b);
        const healthyShards = ownedShards.filter(id => shardReadiness(node, id) === true);
        const unhealthyShards = ownedShards.filter(id => shardReadiness(node, id) === false);
        const unknownShards = ownedShards.filter(id => shardReadiness(node, id) == null);
        const assigned = classified.filter(g => g.ownerRole === role);
        const online = assigned.filter(g => g.status === 'online');
        const offline = assigned.filter(g => g.status === 'offline');
        const unknown = assigned.filter(g => g.status === 'unknown');
        const inferred = assigned.filter(g => g.reason === 'guild_cache_complete');
        const incorrect = assigned.filter(g => g.incorrect === true);
        const cacheComplete = guildCacheComplete(node, assigned.length);
        const stableAge = num(node && node.stableSinceAgeMs);
        const recovering = Boolean(node) && health !== 'offline' && health !== 'never'
            && stableAge != null && stableAge < recoveryStabilityMs;
        let failoverStatus = 'unknown';
        const restartRefused = node && node.restart && node.restart.accepted === false
            && ['not_supervised', 'panel_restart_not_enabled', 'restart_loop_detected'].includes(node.restart.reason);
        if (!node) failoverStatus = 'unknown';
        else if (health === 'never' || health === 'offline') failoverStatus = 'offline';
        else if (restartRefused && node.serving === false) failoverStatus = 'restart_required';
        else if (recovering) failoverStatus = 'recovering';
        else if (ownedShards.length === 0) failoverStatus = 'standby';
        else if (unknownShards.length === ownedShards.length && cacheComplete) failoverStatus = 'serving';
        else if (unknownShards.length === ownedShards.length) failoverStatus = 'unknown';
        else if (unhealthyShards.length > 0 || unknownShards.length > 0) failoverStatus = 'degraded';
        else failoverStatus = 'serving';

        const preferredShards = [...new Set([...ownerByShard.values()]
            .filter(o => o.preferredRole === role)
            .map(o => o.shardId))].sort((a, b) => a - b);
        const temporaryShards = ownedShards.filter(id => {
            const owner = ownerByShard.get(id);
            return owner && owner.preferredRole && owner.preferredRole !== role;
        });

        return {
            role,
            label: `Cluster ${ROLE_ORDER.indexOf(role) >= 0 ? ROLE_ORDER.indexOf(role) + 1 : roles.indexOf(role) + 1}`,
            nodeName: node ? node.nodeName || null : null,
            health,
            // Why the node is in this state, in one word the UI can show next to
            // the Online/Offline chip. Never fabricates a reason for a node
            // that simply has not reported yet.
            healthReason: !node
                ? 'never_reported'
                : (health === 'never' ? 'never_reported'
                    : (health === 'offline' ? 'heartbeat_expired'
                        : (node.serving === false ? `idle:${node.idleReason || 'no_shards'}`
                            : (health === 'stale' ? 'heartbeat_late' : 'heartbeat_fresh')))),
            // Process / gateway / serving are independent; carry all three.
            serving: node && node.serving !== undefined ? node.serving : null,
            idleReason: node ? node.idleReason || null : null,
            adoption: node ? node.adoption || null : null,
            restart: node ? node.restart || null : null,
            online: health === 'online' || health === 'stale',
            failoverStatus,
            recovering,
            ownedShards,
            healthyShards,
            unhealthyShards,
            unknownShards,
            preferredShards,
            temporaryShards,
            guildsAssigned: assigned.length,
            guildsOnline: online.length,
            guildsOffline: offline.length,
            guildsUnknown: unknown.length,
            // Online from the owner's complete guild cache rather than an
            // observed per-shard READY. Exposed so the dashboard can say so.
            guildsInferred: inferred.length,
            shardsInferred: unknownShards.length === ownedShards.length && cacheComplete,
            // Only defined when the caller supplied both the displayed
            // presence and the real membership. Otherwise it is unknown, and
            // reporting 0 would claim a correctness check that never ran.
            incorrectClassifications: actualMembers ? incorrect.length : null,
            lastHeartbeatAgeMs: node ? num(node.ageMs) : null,
            lastHeartbeat: node ? node.lastHeartbeat || null : null,
            shardReady: node ? num(node.shardReady) : null,
            shardTotal: node ? num(node.shardTotal) : null,
            guildCount: node ? num(node.guildCount) : null,
            generation: node ? num(node.generation) : null,
            // ── Monitoring: node health, shard health and guild availability are
            // three separate answers, so each is published on its own. ──
            assignedShards: ownedShards,
            // Attached = a socket exists (may still be CONNECTING).
            activeShards: node && Array.isArray(node.attachedShardIds)
                ? [...node.attachedShardIds].map(Number).filter(Number.isInteger).sort((a, b) => a - b)
                : healthyShards,
            connectedShards: node && node.gateway && node.gateway.connectedCount != null
                ? Number(node.gateway.connectedCount)
                : null,
            gatewayReadyShards: node && node.gateway && node.gateway.readyCount != null
                ? Number(node.gateway.readyCount)
                : healthyShards.length,
            resumedShards: node && node.gateway && node.gateway.resumedCount != null
                ? Number(node.gateway.resumedCount)
                : null,
            pendingTransfers: node && node.transfers ? (node.transfers.pending || []) : [],
            pendingTransferShards: node && node.transfers && Array.isArray(node.transfers.pendingShardIds)
                ? node.transfers.pendingShardIds
                : [],
            failedTransfers: node && node.transfers ? (node.transfers.failed || []) : [],
            completedTransfers: node && node.transfers ? (node.transfers.completed || []) : [],
            // Released with a cooldown: this node will not re-claim them yet.
            releasedShards: node && Array.isArray(node.releasedShards) ? node.releasedShards : [],
            lastGatewayReadyAt: node && node.gateway && node.gateway.lastReadyAt != null
                ? Number(node.gateway.lastReadyAt)
                : null,
            lastGatewayAckAt: node && node.gateway && node.gateway.lastAckAt != null
                ? Number(node.gateway.lastAckAt)
                : null,
            lastGuildSyncAgeMs: node && node.guildSyncAt != null
                ? Math.max(0, Date.now() - Number(node.guildSyncAt))
                : null,
            guildsAvailable: node && node.guildsAvailable != null ? Number(node.guildsAvailable) : null,
            guildsUnavailable: node && node.guildsUnavailable != null ? Number(node.guildsUnavailable) : null,
        };
    });

    const totals = {
        guilds: classified.length,
        online: classified.filter(g => g.status === 'online').length,
        offline: classified.filter(g => g.status === 'offline').length,
        unknown: classified.filter(g => g.status === 'unknown').length,
        inferred: classified.filter(g => g.reason === 'guild_cache_complete').length,
        incorrect: actualMembers ? classified.filter(g => g.incorrect === true).length : null,
        duplicates: duplicates.length,
        shards: Number(shardCount) || 0,
    };

    return { nodes: reports, guilds: classified, totals, duplicates, lease };
}

/**
 * Turn a resolved sharding config into the operator-facing timing table.
 * Everything is derived from the SAME config the runtime uses, so the report
 * cannot drift from the implementation.
 */
function timingSummary(config = {}) {
    // `config` may be the full resolveShardConfig() result (where the
    // shard-only `heartbeatMs` is the 15s standby cadence and the EFFECTIVE
    // node heartbeat lives in `timing.heartbeatMs`) or an already-flattened
    // timing object. Prefer the effective value in both shapes.
    const heartbeatMs = (config.timing && num(config.timing.heartbeatMs))
        || num(config.heartbeatMs)
        || 30000;
    const failureTimeoutMs = (config.timing && num(config.timing.failureTimeoutMs))
        || num(config.failureTimeoutMs)
        || 60000;
    const leaseMs = (config.timing && num(config.timing.leaseMs))
        || num(config.leaseMs)
        || 60000;
    const reconcileIntervalMs = num(config.reconcileIntervalMs)
        || (config.timing && num(config.timing.reconcileIntervalMs))
        || 10000;
    const reclaimAfterMs = num(config.reclaimAfterMs)
        || (config.timing && num(config.timing.reclaimAfterMs))
        || Math.max(leaseMs, failureTimeoutMs);
    const recoveryStabilityMs = num(config.recoveryStabilityMs) || 60000;
    return {
        heartbeatMs,
        heartbeatIntervalMs: heartbeatMs,
        failureTimeoutMs,
        missedHeartbeats: Math.max(1, Math.ceil(failureTimeoutMs / heartbeatMs)),
        leaseMs,
        leaseRenewIntervalMs: reconcileIntervalMs,
        leaseExpiryCheckIntervalMs: reconcileIntervalMs,
        failoverDetectionMs: reclaimAfterMs,
        reclaimAfterMs,
        // A dead node's shard is claimable at the lease boundary, and a healthy
        // peer notices on its next reconcile tick.
        worstCaseFailoverMs: reclaimAfterMs + reconcileIntervalMs,
        recoveryStabilityMs,
        recoveryBatch: num(config.recoveryBatch) || 1,
        gatewayLostTimeoutMs: num(config.gatewayLostTimeoutMs)
            || (config.timing && num(config.timing.gatewayLostTimeoutMs))
            || 90000,
        shardAddDelayMs: num(config.shardAddDelayMs) || 0,
        warnings: (Array.isArray(config.warnings) ? config.warnings : null)
            || (config.timing && Array.isArray(config.timing.warnings) ? config.timing.warnings : [])
            || [],
    };
}

module.exports = {
    ROLE_ORDER,
    // Discord's guild → shard mapping; re-exported so every consumer and test
    // uses the SAME function instead of re-deriving it.
    shardIdFor,
    indexNodes,
    nodeHealth,
    shardReadiness,
    guildCacheComplete,
    assignedCountsByRole,
    buildOwnership,
    classifyGuild,
    classifyGuilds,
    buildNodeGuildReport,
    timingSummary,
};
