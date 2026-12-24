/**
 * Fleet planner — pure, deterministic, no I/O.
 *
 * Every node runs this same function against the same shared snapshot
 * (bot_shard_assignment + bot_node_status). Because the inputs and the scoring
 * are deterministic, every node independently reaches the SAME decision about
 * who should own each shard, and the atomic claim in the store is what turns
 * that decision into exactly one owner.
 *
 * Two ownership concepts are kept apart:
 *
 *   preferred  the deterministic plan owner (utils/sharding/assignment.js).
 *              It is stable and is never overwritten by a failover.
 *   current    the node actually serving the shard right now. It differs from
 *              preferred only while the preferred node is unavailable, or
 *              while a recovered node is still inside its stability window.
 *
 * The planner never assigns a shard to a node that is unhealthy, over its
 * capacity, or still recovering. If no node can take a shard it reports
 * `capacityExhausted` and leaves the existing (healthy) ownership untouched —
 * overloading a survivor is how a single failure becomes a cascade.
 */

const { planAssignment } = require('./assignment');

function normalizeRole(role) {
    return String(role || '').trim().toLowerCase();
}

function num(value) {
    if (value == null || value === '') return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

/**
 * Classify one node for assignment purposes.
 *
 * `alive`      the process is heartbeating (may still be at capacity)
 * `stable`     it has been healthy long enough to reclaim preferred shards
 * `accepting`  it can take another shard right now
 */
function classifyNode(row, config, now = Date.now()) {
    if (!row) {
        return {
            role: null, nodeName: null, ageMs: null, alive: false, stable: false,
            accepting: false, degradedEligible: false, reclaimReady: false,
            configMatches: true, known: false, reason: 'missing',
            overCapacity: false, overShards: false,
            shardCount: 0, maxShards: config.maxPerNode,
            cpuPercent: null, ramPercent: null, shardIds: null,
        };
    }
    const ageMs = num(row.ageMs);
    const alive = ageMs != null && ageMs <= config.failureTimeoutMs;
    const cpu = num(row.cpuPercent);
    const ramMB = num(row.ramMB);
    const ramTotalMB = num(row.ramTotalMB);
    const ramPercent = ramMB != null && ramTotalMB ? (ramMB / ramTotalMB) * 100 : null;
    const maxShards = Math.max(1, num(row.maxShards) || config.maxPerNode);
    const shardIds = Array.isArray(row.shardIds) ? row.shardIds.map(Number).filter(Number.isInteger) : null;
    const shardCount = shardIds ? shardIds.length : Math.max(0, num(row.shardCount) || 0);
    // The cluster-wide SHARD_COUNT a node publishes. A node configured with a
    // different total computes a different plan, so it must not claim or
    // reclaim shards until it is fixed.
    const reportedGlobalShardCount = num(row.globalShardCount);
    const configMatches = reportedGlobalShardCount == null
        || reportedGlobalShardCount === Number(config.shardCount);
    // stableSinceAgeMs is how long the node has been continuously heartbeating.
    // A node that just restarted has a small value; one that never failed has
    // a large one. Unknown (legacy row) is treated as stable.
    const stableAge = num(row.stableSinceAgeMs);
    const stable = stableAge == null ? true : stableAge >= config.recoveryStabilityMs;
    const overCpu = cpu != null && cpu > config.maxCpuPercent;
    const overRam = ramPercent != null && ramPercent > config.maxRamPercent;
    // A hard-shard cap is a correctness limit (one process can only serve so
    // many sessions); CPU/RAM are soft limits. The two must never be collapsed:
    // refusing failover because a survivor is over its soft CPU threshold leaves
    // the dead node's shards unserved forever, which is strictly worse than
    // serving them slowly.
    const overShards = shardCount >= maxShards;
    const overCapacity = overCpu || overRam;
    let reason = 'ok';
    if (!alive) reason = 'unhealthy';
    else if (!configMatches) reason = 'config_mismatch';
    else if (overCpu) reason = 'cpu_capacity';
    else if (overRam) reason = 'ram_capacity';
    else if (overShards) reason = 'shard_capacity';
    else if (!stable) reason = 'recovering';
    return {
        role: normalizeRole(row.role),
        nodeName: row.nodeName || null,
        known: true,
        ageMs,
        alive,
        stable,
        overCapacity,
        overShards,
        // A node may serve NEW (unowned/failover) shards as soon as it is alive
        // and under capacity. Reclaiming a preferred shard from a temporary
        // owner additionally requires `reclaimReady` (the stability window).
        accepting: alive && configMatches && !overCapacity && !overShards,
        // Degraded takeover: alive, config-matching, below the HARD shard cap,
        // but above the soft CPU/RAM threshold. Used only when no `accepting`
        // node exists and a shard would otherwise be unserved.
        degradedEligible: alive && configMatches && !overShards,
        reclaimReady: alive && configMatches && stable && !overCapacity && !overShards,
        configMatches,
        reason,
        shardCount,
        maxShards,
        cpuPercent: cpu,
        ramPercent,
        shardIds,
    };
}

/** Lower score = a better target for one more shard. */
function loadScore(state, shardCount = null) {
    const count = shardCount == null ? state.shardCount : shardCount;
    const load = state.maxShards > 0 ? count / state.maxShards : 1;
    const cpu = state.cpuPercent == null ? 0 : Math.min(1, state.cpuPercent / 100);
    const ram = state.ramPercent == null ? 0 : Math.min(1, state.ramPercent / 100);
    return (load * 0.6) + (cpu * 0.2) + (ram * 0.2);
}

/**
 * @param {object} input
 * @param {Array}  input.assignments   rows from the ownership registry
 * @param {Array}  input.nodes         rows from bot_node_status
 * @param {object} input.plan          planAssignment() output
 * @param {object} input.config        resolveShardConfig() output
 * @param {number} [input.now]
 * @returns {object} deterministic fleet plan
 */
function planFleet({ assignments = [], nodes = [], plan, config, now = Date.now() }) {
    const preferred = plan && plan.plan ? plan.plan : {};
    const order = (plan && plan.order ? plan.order : config.nodes).map(normalizeRole);
    const stateByRole = new Map();
    for (const role of order) stateByRole.set(role, classifyNode(null, config, now));
    for (const row of nodes) {
        const role = normalizeRole(row.role);
        if (!role) continue;
        stateByRole.set(role, classifyNode(row, config, now));
    }

    const assignmentByShard = new Map();
    for (const row of assignments) {
        const shardId = Number(row.shardId);
        if (!Number.isInteger(shardId)) continue;
        assignmentByShard.set(shardId, { ...row, ownerRole: normalizeRole(row.ownerRole) });
    }

    // Simulated per-node shard counts. They start from what each node actually
    // serves (published heartbeat) and grow as the planner assigns shards, so
    // failover work is spread across the healthy nodes instead of piling onto
    // the first one.
    const simulated = new Map();
    const ownedCount = new Map();
    for (const row of assignmentByShard.values()) {
        if (!row.ownerRole) continue;
        ownedCount.set(row.ownerRole, (ownedCount.get(row.ownerRole) || 0) + 1);
    }
    for (const [role, state] of stateByRole) {
        // A node that has not published its shard list is assumed to be serving
        // what the registry says it owns, so capacity math never undercounts it.
        const assumed = state.shardIds == null ? (ownedCount.get(role) || 0) : 0;
        simulated.set(role, Math.max(state.shardCount, assumed));
    }

    const targets = new Map();
    const releases = [];
    const handovers = [];
    const failovers = [];
    const capacityExhausted = [];
    const degradedTakeovers = [];

    const preferredRoleFor = (shardId) => {
        for (const role of order) {
            if ((preferred[role] || []).includes(shardId)) return role;
        }
        return null;
    };

    const candidatesFor = (excludeRole = null) => {
        const list = [];
        for (const role of order) {
            if (role === excludeRole) continue;
            const state = stateByRole.get(role);
            if (!state || !state.accepting) continue;
            if ((simulated.get(role) || 0) >= state.maxShards) continue;
            list.push({ role, state });
        }
        return list;
    };

    const chooseOwner = (shardId, preferredRole, { excludeRole = null } = {}) => {
        const candidates = candidatesFor(excludeRole);
        if (!candidates.length) return null;
        const score = (candidate) => loadScore(candidate.state, simulated.get(candidate.role) || 0);
        const pref = preferredRole ? candidates.find(c => c.role === preferredRole) : null;
        // `preferred-first` always hands a shard back to its preferred node when
        // that node is ready. `balanced`/`least-shards` still prefer it when the
        // load difference is not material.
        if (pref && (config.reassignPolicy === 'preferred-first' || config.reassignPolicy === 'balanced')) {
            const best = candidates.reduce((a, b) => (score(a) <= score(b) ? a : b));
            // Only defer to the preferred node if it is not clearly more loaded.
            if (score(pref) <= score(best) + 0.15) return pref.role;
        }
        if (config.reassignPolicy === 'least-shards') {
            return candidates.reduce((a, b) => {
                const ca = simulated.get(a.role) || 0;
                const cb = simulated.get(b.role) || 0;
                if (ca !== cb) return ca < cb ? a : b;
                return score(a) <= score(b) ? a : b;
            }).role;
        }
        return candidates.reduce((a, b) => (score(a) <= score(b) ? a : b)).role;
    };

    /**
     * Last resort when NO node is under its soft CPU/RAM threshold: pick the
     * least-loaded ALIVE node that is still below its HARD shard cap. Serving an
     * otherwise-unserved shard on a busy node is better than not serving it at
     * all, and this is what stops "a survivor exists but failover never
     * completes" when the whole fleet is near its CPU limit.
     *
     * Hard-cap and liveness rules are still enforced, so this can never
     * overload a node or resurrect a dead one.
     */
    const chooseDegradedOwner = (preferredRole, { excludeRole = null } = {}) => {
        let best = null;
        for (const role of order) {
            if (role === excludeRole) continue;
            const state = stateByRole.get(role);
            if (!state || !state.degradedEligible) continue;
            if ((simulated.get(role) || 0) >= state.maxShards) continue;
            const score = loadScore(state, simulated.get(role) || 0);
            if (!best || score < best.score) best = { role, score, state };
        }
        if (!best) return null;
        // Prefer the deterministic owner when it is itself eligible: a degraded
        // return to the preferred node is still the best eventual outcome.
        if (preferredRole) {
            const prefState = stateByRole.get(preferredRole);
            if (prefState && prefState.degradedEligible
                && (simulated.get(preferredRole) || 0) < prefState.maxShards) {
                return preferredRole;
            }
        }
        return best.role;
    };

    // A node publishes the shards it actually serves. `null` means "unknown"
    // (assume serving); an explicit list that omits a shard means the row is a
    // stale leftover from a previous process and may be reclaimed.
    const isServing = (state, shardId) => !state || !Array.isArray(state.shardIds) || state.shardIds.includes(shardId);

    const shardCount = Math.max(0, Number(plan && plan.shardCount) || config.shardCount);
    for (let shardId = 0; shardId < shardCount; shardId++) {
        const preferredRole = preferredRoleFor(shardId);
        const row = assignmentByShard.get(shardId);
        const currentRole = row ? row.ownerRole : null;
        const currentState = currentRole ? stateByRole.get(currentRole) : null;
        const preferredState = preferredRole ? stateByRole.get(preferredRole) : null;

        // A shard that is not in the plan any more is released (plan shrink).
        if (!preferredRole) continue;

        // 1. A healthy current owner keeps the shard. This is what guarantees
        //    healthy nodes continue serving their existing shards and that a
        //    transient heartbeat blip never triggers a mass migration.
        if (row && currentState && currentState.alive && isServing(currentState, shardId)) {
            // 1a. Temporary owner, preferred node is back and stable: request a
            //     controlled handover. The current owner releases the lease; the
            //     preferred node claims it on its next tick. Never both at once.
            if (
                config.failoverEnabled
                && preferredRole
                && preferredRole !== currentRole
                && preferredState
                && preferredState.reclaimReady
            ) {
                targets.set(shardId, preferredRole);
                handovers.push({
                    shardId,
                    fromRole: currentRole,
                    toRole: preferredRole,
                    reason: 'preferred_recovery',
                    recoveryStatus: row.recoveryStatus || null,
                });
            } else {
                targets.set(shardId, currentRole);
            }
            continue;
        }

        // 2. No owner, or the owner is not heartbeating: choose a healthy node.
        //    A failed node's shards are distributed over the survivors.
        //
        //    An UNOWNED shard stays reserved for its preferred node unless that
        //    node is known to be dead. Without this, the first host to boot
        //    would claim the whole shard set before its peers had written a
        //    heartbeat — the exact boot race that leaves the others standing by.
        if ((!row || !row.ownerRole) && preferredRole) {
            const prefKnown = preferredState ? preferredState.known : false;
            if (!prefKnown) {
                targets.set(shardId, preferredRole);
                continue;
            }
            if (preferredState.alive && preferredState.accepting) {
                targets.set(shardId, preferredRole);
                continue;
            }
        }
        if (!config.failoverEnabled && row) {
            // Failover disabled: never move a shard off its recorded owner.
            targets.set(shardId, currentRole);
            continue;
        }
        const excludeRole = currentRole && (!currentState || !currentState.alive || !isServing(currentState, shardId))
            ? currentRole : null;
        const target = chooseOwner(shardId, preferredRole, { excludeRole });
        if (!target) {
            // No node is under the soft CPU/RAM threshold. Before declaring the
            // shard blocked, try a degraded takeover — but only once the shard
            // has been claimable for `degradedGraceMs`. The grace window means a
            // one-off temperature spike never shifts work onto an already-hot
            // node (which is how a failover becomes a cascade), while a shard
            // that would otherwise stay dark forever is still rescued.
            const claimableForMs = row == null || row.ageMs == null ? Infinity : Number(row.ageMs) - config.leaseMs;
            const graceElapsed = claimableForMs >= (config.degradedGraceMs || 0);
            const degraded = graceElapsed ? chooseDegradedOwner(preferredRole, { excludeRole }) : null;
            if (degraded) {
                targets.set(shardId, degraded);
                simulated.set(degraded, (simulated.get(degraded) || 0) + 1);
                degradedTakeovers.push({
                    shardId,
                    fromRole: currentRole,
                    toRole: degraded,
                    reason: !currentState || !currentState.alive ? 'degraded_owner_unhealthy' : 'degraded_owner_not_serving',
                });
                if (row && currentRole && currentRole !== degraded) {
                    failovers.push({
                        shardId,
                        fromRole: currentRole,
                        toRole: degraded,
                        reason: !currentState || !currentState.alive ? 'owner_unhealthy' : 'owner_not_serving',
                        degraded: true,
                    });
                }
                continue;
            }
            capacityExhausted.push({
                shardId,
                preferredRole,
                currentRole,
                reason: 'no_capacity',
            });
            // Preserve the last known owner rather than dropping the shard.
            if (currentRole) targets.set(shardId, currentRole);
            continue;
        }
        targets.set(shardId, target);
        simulated.set(target, (simulated.get(target) || 0) + 1);
        if (row && currentRole && currentRole !== target) {
            failovers.push({
                shardId,
                fromRole: currentRole,
                toRole: target,
                reason: !currentState || !currentState.alive ? 'owner_unhealthy' : 'owner_not_serving',
            });
        }
    }

    // 3. Shards this role still owns but the plan gives to someone else. A
    //    healthy owner is never stripped of a shard just because the preferred
    //    node wants it back while it is still recovering; the planner only
    //    releases on an explicit handover (1a) or when the shard is no longer
    //    part of the plan (plan shrink). A row whose owner heartbeat says it no
    //    longer serves that shard is also released, so a restarted process with
    //    a smaller share does not block its peers.
    for (const [shardId, row] of assignmentByShard) {
        const ownerState = row.ownerRole ? stateByRole.get(row.ownerRole) : null;
        if (row.ownerRole && ownerState && ownerState.alive && !isServing(ownerState, shardId)) {
            const preferredRole = preferredRoleFor(shardId);
            const target = targets.get(shardId) || preferredRole || null;
            if (!releases.some(r => r.shardId === shardId)) {
                releases.push({ shardId, fromRole: row.ownerRole, toRole: target, reason: 'owner_not_serving' });
            }
        }
    }
    for (const [shardId, row] of assignmentByShard) {
        if (!targets.has(shardId) && row.ownerRole) {
            const preferredRole = preferredRoleFor(shardId);
            const toRole = preferredRole || null;
            releases.push({ shardId, fromRole: row.ownerRole, toRole, reason: 'not_in_plan' });
        }
    }

    return {
        targets,
        releases,
        handovers,
        failovers,
        capacityExhausted,
        degradedTakeovers,
        // Fast membership test for the coordinator (degraded claims still count
        // against the per-tick recovery batch so they cannot storm).
        degradedShards: new Set(degradedTakeovers.map(entry => entry.shardId)),
        states: stateByRole,
        preferred,
        shardCount,
        order,
    };
}

module.exports = { planFleet, classifyNode, loadScore, normalizeRole };
