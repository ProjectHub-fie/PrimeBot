/**
 * Capacity-aware shard planner (pure).
 *
 * Given the healthy clusters, their measured capacity and the current
 * ownership, decide where every shard SHOULD live and which individual shard
 * moves are needed to get there.
 *
 * Design rules:
 *  - stability first: a shard that is already on an eligible cluster stays
 *    there unless that cluster is over its share. Re-planning a balanced fleet
 *    must produce zero moves (no churn, no gateway reconnect spikes).
 *  - capacity-aware: the share of each cluster is proportional to its measured
 *    headroom (CPU/RAM/guilds/failure history), not `shardCount / nodeCount`.
 *  - capacity exhaustion is reported, never looped over: if the healthy
 *    clusters cannot hold every shard, the leftover shards are returned in
 *    `unassigned` and `capacityExhausted` is true.
 *  - deterministic: the same inputs always produce the same plan (role order,
 *    then shard id), so three clusters independently reach the same decision.
 */

const { nodeWeight, CAPACITY_DEFAULTS } = require('./capacity');

const PLANNER_DEFAULTS = Object.freeze({
    // A difference of this many shards between clusters is acceptable. One is
    // the minimum possible imbalance for an uneven split, so this is the
    // tightest setting that does not thrash.
    threshold: 1,
    // Per-round cap on moves (rolling reassignment). 0 = no cap.
    maxMovesPerRound: 1,
    // 0 = derived from the fleet size (ceil(shards/nodes) + 1).
    maxPerNode: 0,
});

function normalizeRole(role) {
    return String(role || '').trim().toLowerCase();
}

function num(value, fallback = null) {
    if (value == null) return fallback;
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
}

/** Accept an object map or an array of assignment rows. */
function currentOwnerMap(current) {
    const map = new Map();
    if (!current) return map;
    if (Array.isArray(current)) {
        for (const row of current) {
            const shardId = num(row && row.shardId);
            if (shardId == null) continue;
            map.set(shardId, {
                ownerRole: normalizeRole(row.ownerRole),
                epoch: num(row.epoch, 0),
            });
        }
        return map;
    }
    for (const [key, value] of Object.entries(current)) {
        const shardId = num(key);
        if (shardId == null) continue;
        map.set(shardId, {
            ownerRole: normalizeRole(value && (value.ownerRole || value.role)),
            epoch: num(value && value.epoch, 0),
        });
    }
    return map;
}

/**
 * Largest-remainder apportionment, capped and floored.
 * @returns {{ counts: number[], capacity: number, exhausted: boolean }}
 */
function apportion(weights, shardCount, { maxPerNode = 0, minPerNode = 0 } = {}) {
    const n = weights.length;
    if (!n || shardCount <= 0) return { counts: new Array(n).fill(0), capacity: 0, exhausted: shardCount > 0 };

    const totalWeight = weights.reduce((a, b) => a + b, 0) || n;
    const raw = weights.map(w => (shardCount * w) / totalWeight);
    const counts = raw.map(v => Math.floor(v + 1e-9));

    // Largest remainder first, ties broken by position (stable).
    let remaining = shardCount - counts.reduce((a, b) => a + b, 0);
    const byRemainder = raw
        .map((v, i) => ({ i, frac: v - Math.floor(v + 1e-9) }))
        .sort((a, b) => b.frac - a.frac || a.i - b.i);
    for (let k = 0; remaining > 0; k++, remaining--) {
        counts[byRemainder[k % byRemainder.length].i] += 1;
    }

    // Cap, then redistribute the excess to whoever still has headroom.
    let excess = 0;
    if (maxPerNode > 0) {
        for (let i = 0; i < n; i++) {
            if (counts[i] > maxPerNode) {
                excess += counts[i] - maxPerNode;
                counts[i] = maxPerNode;
            }
        }
        let guard = 0;
        while (excess > 0 && guard++ < shardCount * 2) {
            // Lowest current count first so the excess spreads evenly.
            let target = -1;
            for (let i = 0; i < n; i++) {
                if (counts[i] >= maxPerNode) continue;
                if (target === -1 || counts[i] < counts[target]) target = i;
            }
            if (target === -1) break;
            counts[target] += 1;
            excess -= 1;
        }
    }

    // Every eligible cluster should serve at least one shard when there are
    // enough shards to go round (an idle cluster that owns nothing is a cluster
    // whose capacity is wasted).
    const floor = Math.max(1, minPerNode);
    if (shardCount >= n && floor >= 1) {
        let guard = 0;
        while (guard++ < n * shardCount) {
            const zero = counts.findIndex(c => c < floor);
            if (zero === -1) break;
            let donor = -1;
            for (let i = 0; i < n; i++) {
                if (counts[i] > floor && (donor === -1 || counts[i] > counts[donor])) donor = i;
            }
            if (donor === -1) break;
            counts[donor] -= 1;
            counts[zero] += 1;
        }
    }

    const capacity = counts.reduce((a, b) => a + b, 0);
    return { counts, capacity, exhausted: capacity < shardCount };
}

/**
 * @param {object} input
 * @param {number} input.shardCount
 * @param {Array<object>} input.nodes      [{ role, eligible, cpuPercent, ramMB, ramTotalMB, guildCount, failureCount }]
 * @param {object|Array} [input.current]   current ownership (map or rows)
 * @param {object} [input.options]
 * @returns {{ target: Record<string, number[]>, counts: Record<string, number>,
 *             weights: Record<string, number>, moves: Array<object>,
 *             unassigned: number[], capacityExhausted: boolean,
 *             balanced: boolean, reason: string, threshold: number }}
 */
function planShards({ shardCount = 0, nodes = [], current = null, options = {} } = {}) {
    const opts = { ...PLANNER_DEFAULTS, ...options };
    const capacityOptions = { ...CAPACITY_DEFAULTS, ...(opts.capacity || {}) };
    const count = Math.max(0, Math.floor(Number(shardCount) || 0));
    const allShards = Array.from({ length: count }, (_, i) => i);
    const ownerMap = currentOwnerMap(current);

    const list = (Array.isArray(nodes) ? nodes : [])
        .filter(n => n && n.role)
        .map(n => ({ ...n, role: normalizeRole(n.role) }));
    const eligibleNodes = list.filter(n => n.eligible !== false);
    const eligibleRoles = eligibleNodes.map(n => n.role);
    const eligibleSet = new Set(eligibleRoles);

    const emptyResult = (reason, extra = {}) => ({
        target: {},
        counts: {},
        weights: {},
        moves: [],
        unassigned: [...allShards],
        capacityExhausted: count > 0,
        balanced: count === 0,
        reason,
        threshold: opts.threshold,
        ...extra,
    });

    if (!count) {
        return { target: {}, counts: {}, weights: {}, moves: [], unassigned: [], capacityExhausted: false, balanced: true, reason: 'no_shards', threshold: opts.threshold };
    }
    if (!eligibleRoles.length) return emptyResult('no_healthy_nodes');

    // Capacity weights (1 = average headroom, lower = busier).
    const weights = eligibleRoles.map(role => {
        const node = eligibleNodes.find(n => n.role === role);
        return nodeWeight(node, { fleet: eligibleNodes, options: capacityOptions });
    });
    const maxPerNode = opts.maxPerNode > 0
        ? opts.maxPerNode
        : Math.max(1, Math.ceil(count / Math.max(1, eligibleRoles.length)) + 1);

    const { counts, capacity, exhausted } = apportion(weights, count, {
        maxPerNode,
        minPerNode: opts.minPerNode || 1,
    });

    // ── assignment: keep first, then place the rest ────────────────────────
    const target = {};
    const remaining = {};
    eligibleRoles.forEach((role, i) => {
        target[role] = [];
        remaining[role] = counts[i];
    });

    const unplaced = [];
    for (const shardId of allShards) {
        const owner = ownerMap.get(shardId);
        const role = owner && owner.ownerRole;
        if (role && remaining[role] > 0) {
            target[role].push(shardId);
            remaining[role] -= 1;
        } else {
            unplaced.push(shardId);
        }
    }

    const unassigned = [];
    for (const shardId of unplaced) {
        // Least-filled cluster first; ties by role order (deterministic).
        let best = -1;
        for (let i = 0; i < eligibleRoles.length; i++) {
            const role = eligibleRoles[i];
            if (remaining[role] <= 0) continue;
            if (best === -1 || remaining[role] > remaining[eligibleRoles[best]]) best = i;
        }
        if (best === -1) {
            unassigned.push(shardId);
            continue;
        }
        const role = eligibleRoles[best];
        target[role].push(shardId);
        remaining[role] -= 1;
    }

    for (const role of eligibleRoles) target[role].sort((a, b) => a - b);

    // ── moves ──────────────────────────────────────────────────────────────
    const destOf = new Map();
    for (const role of eligibleRoles) for (const shardId of target[role]) destOf.set(shardId, role);

    const moves = [];
    for (const shardId of allShards) {
        const dest = destOf.get(shardId);
        if (!dest) continue;
        const owner = ownerMap.get(shardId);
        const from = owner ? owner.ownerRole : null;
        if (from === dest) continue;
        let kind;
        if (!from) kind = 'assign';
        else if (eligibleSet.has(from)) kind = 'balance';
        else kind = 'failover';
        moves.push({
            shardId,
            from,
            to: dest,
            epoch: owner ? owner.epoch : 0,
            kind,
        });
    }

    // Hysteresis: if every cluster is eligible and BOTH the current ownership
    // and the target are within the threshold, the small capacity difference is
    // not worth a reconnect. (Comparing only the target would suppress a
    // genuinely unbalanced fleet, e.g. every shard on one cluster.)
    const currentCounts = new Map(eligibleRoles.map(r => [r, 0]));
    for (const shardId of allShards) {
        const owner = ownerMap.get(shardId);
        if (owner && currentCounts.has(owner.ownerRole)) {
            currentCounts.set(owner.ownerRole, currentCounts.get(owner.ownerRole) + 1);
        }
    }
    const currentSpread = Math.max(...currentCounts.values()) - Math.min(...currentCounts.values());
    const targetSpread = Math.max(...counts) - Math.min(...counts);
    const onlyBalance = moves.every(m => m.kind === 'balance');
    if (onlyBalance && !unassigned.length
        && targetSpread <= opts.threshold
        && currentSpread <= opts.threshold) {
        return {
            target: Object.fromEntries(eligibleRoles.map(r => [r, [...target[r]]])),
            counts: Object.fromEntries(eligibleRoles.map((r, i) => [r, counts[i]])),
            weights: Object.fromEntries(eligibleRoles.map((r, i) => [r, weights[i]])),
            moves: [],
            unassigned: [],
            capacityExhausted: false,
            balanced: true,
            reason: 'balanced',
            threshold: opts.threshold,
        };
    }

    // Failover/assign first: an unserved shard matters more than tidying a
    // balanced-but-slightly-uneven fleet.
    const priority = { failover: 0, assign: 1, balance: 2 };
    moves.sort((a, b) => (priority[a.kind] - priority[b.kind]) || (a.shardId - b.shardId));

    let planned = moves;
    if (opts.maxMovesPerRound > 0 && moves.length > opts.maxMovesPerRound) {
        planned = moves.slice(0, opts.maxMovesPerRound);
    }

    let reason = 'balanced';
    if (unassigned.length) reason = 'capacity_exhausted';
    else if (planned.some(m => m.kind === 'failover')) reason = 'failover';
    else if (planned.length) reason = 'rebalance';

    return {
        target: Object.fromEntries(eligibleRoles.map(r => [r, [...target[r]]])),
        counts: Object.fromEntries(eligibleRoles.map((r, i) => [r, counts[i]])),
        weights: Object.fromEntries(eligibleRoles.map((r, i) => [r, weights[i]])),
        moves: planned,
        allMoves: moves,
        unassigned,
        capacityExhausted: exhausted || unassigned.length > 0,
        balanced: planned.length === 0 && unassigned.length === 0,
        reason,
        threshold: opts.threshold,
    };
}

module.exports = { PLANNER_DEFAULTS, planShards, apportion, currentOwnerMap, normalizeRole };
