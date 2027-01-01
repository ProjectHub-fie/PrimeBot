/**
 * Shard coordinator — the control plane that keeps every shard owned by
 * exactly one node.
 *
 * The shared state lives in the season database (`bot_shard_assignment`, next
 * to `bot_node_status`), and every decision is a single atomic statement. That
 * keeps the fleet cheap — no extra process, no extra database, no message bus.
 *
 * Safety rules:
 *  - Every node computes the same deterministic fleet plan (fleetPlan.js) from
 *    the same snapshot, so they agree on the preferred/current owner.
 *  - A shard is only claimed by the node the plan gives it, or as a takeover of
 *    a shard whose owner is genuinely unhealthy and whose lease lapsed.
 *  - A live owner is never preempted: the claim is an atomic upsert whose WHERE
 *    clause refuses to touch a row that was renewed recently.
 *  - A recovered node does not yank its shards back: it asks for a handover and
 *    the temporary owner releases the lease first. Only one node can ever be
 *    connected to a shard.
 *  - Ownership carries an `epoch` that increments when the owner changes, so a
 *    stale writer can be detected (fencing) rather than silently overwriting.
 */

const { planAssignment, shardsFor, ownershipMap, validatePlan } = require('./assignment');
const { planFleet, normalizeRole } = require('./fleetPlan');
const { resolveNodeIdentity } = require('../nodeIdentity');

const DEFAULT_LOGGER = console;

class ShardCoordinator {
    constructor({ store, role, nodeName, config, logger = DEFAULT_LOGGER } = {}) {
        if (!store) throw new Error('ShardCoordinator requires a store');
        if (!config) throw new Error('ShardCoordinator requires a config');
        this.store = store;
        this.config = config;
        this.role = normalizeRole(role || config.role || resolveNodeIdentity(process.env).role);
        this.nodeName = nodeName || resolveNodeIdentity(process.env).nodeName;
        this.logger = logger;
        this._owned = [];
        this._epochs = new Map();
        this._recovering = new Set();
        this._lastCapacityEventAt = new Map();
        this._lastPlan = null;
        this._deadRoles = new Set();
        this._knownRoles = new Set();
        this._lastFleet = null;
    }

    /** Adopt a different role (only used when NODE_ROLE is unset). */
    setRole(role) {
        const next = normalizeRole(role);
        if (next) this.role = next;
        return this.role;
    }

    /** True when another live process is already reporting this role. */
    async roleTakenByPeer() {
        const nodes = await this.store.listNodes();
        const mine = nodes.find(n => n.role === this.role);
        if (!mine) return null;
        if (mine.ageMs != null && mine.ageMs > this.config.failureTimeoutMs) return null;
        if (mine.pid == null) return null;
        return Number(mine.pid) === process.pid ? null : mine;
    }

    /** The deterministic plan for the configured node list. */
    plan() {
        const plan = planAssignment({
            shardCount: this.config.shardCount,
            nodes: this.config.nodes,
            strategy: this.config.strategy,
        });
        const check = validatePlan(plan.plan, plan.shardCount);
        if (!check.ok) {
            this.logger.warn(`[SHARD] plan is inconsistent (missing=${check.missing.join(',') || '-'} duplicates=${check.duplicates.join(',') || '-'}) — falling back to this node's share only`);
        }
        this._lastPlan = plan;
        return plan;
    }

    /** The shards this node should own when every node is healthy. */
    desiredShards() {
        return shardsFor(this.plan().plan, this.role);
    }

    preferredRoleFor(plan, shardId) {
        for (const [role, shards] of Object.entries(plan.plan || {})) {
            if (shards.includes(shardId)) return role;
        }
        return null;
    }

    /**
     * Load the two tables the planner needs in ONE round-trip pair.
     *
     * `reconcile()` used to read `bot_shard_assignment` twice (once for
     * verification, once inside `claim()`) plus `bot_node_status` on every tick.
     * Passing the snapshot through means a steady-state tick costs two reads and
     * one renew instead of three reads and a renew, which is what pulled the
     * fleet's query volume down to a fraction of the old ~90k/day.
     */
    async loadSnapshot() {
        const [assignments, nodes] = await Promise.all([
            this.store.listAssignments(),
            this.store.listNodes(),
        ]);
        return { assignments, nodes };
    }

    /**
     * Reconcile this node's ownership with the fleet. Safe to call repeatedly.
     * Renews the shards we keep, claims the shards the plan gives us, requests
     * handovers for preferred shards held by a temporary owner, and releases
     * shards we should no longer serve.
     *
     * @param {{ snapshot?: { assignments: Array, nodes: Array } }} [opts]
     */
    async claim({ snapshot = null, exclude = [] } = {}) {
        const plan = this.plan();
        // Shards this process recently gave up on are skipped: re-claiming them
        // immediately is a release -> claim -> fail loop. The exclusion is local
        // (and time-bounded), so the registry still shows them unowned for the
        // rest of the fleet.
        const skip = new Set((exclude || []).map(Number).filter(Number.isInteger));
        const desired = shardsFor(plan.plan, this.role).filter(id => !skip.has(id));
        if (!desired.length && !this._owned.length) {
            return {
                shardIds: [], plan, owned: [], takenOver: [], released: [],
                added: [], removed: [], handovers: [], failovers: [], capacityExhausted: [],
                degradedTakeovers: [], epochs: {}, reason: 'not_in_plan', changed: false,
            };
        }

        const assignments = snapshot && snapshot.assignments
            ? snapshot.assignments
            : await this.store.listAssignments();
        const nodes = snapshot && snapshot.nodes
            ? snapshot.nodes
            : await this.store.listNodes();

        const assignmentByShard = new Map(assignments.map(row => [row.shardId, row]));
        const ownedNow = new Set(assignments.filter(row => row.ownerRole === this.role).map(row => row.shardId));
        // This process is alive by definition, even before its first heartbeat
        // has been written. Treat the local row as fresh and (until the
        // heartbeat publishes stable_since) not yet recovery-stable, so an
        // initial claim works while a post-restart reclaim still waits.
        const selfRow = nodes.find(row => row.role === this.role);
        if (selfRow && selfRow.globalShardCount != null
            && Number(selfRow.globalShardCount) !== Number(this.config.shardCount)) {
            const held = assignments.filter(row => row.ownerRole === this.role).map(row => row.shardId);
            if (held.length) await this.store.release(held, { role: this.role }).catch(() => {});
            this._owned = [];
            this._epochs.clear();
            this.logger.error(`[SHARD] ${this.role} publishes SHARD_COUNT=${selfRow.globalShardCount}, cluster expects ${this.config.shardCount} — refusing shard ownership until the configuration matches.`);
            return {
                shardIds: [], plan, owned: [], takenOver: [], released: held,
                added: [], removed: [], handovers: [], failovers: [], capacityExhausted: [],
                epochs: {}, reason: 'shard_count_mismatch', changed: held.length > 0,
            };
        }
        // If the heartbeat is from THIS process, merge in the shards we have
        // claimed but not yet published (the heartbeat is up to 30s old). If it
        // is from a PREVIOUS process with the same role, trust its published
        // list — that is how a restarted node releases the larger share it no
        // longer serves.
        const selfIsThisProcess = selfRow && Number(selfRow.pid) === process.pid;
        const selfHasPublished = selfRow && Array.isArray(selfRow.shardIds);
        // A node whose heartbeat has not published a shard list yet still serves
        // what the registry says it owns. Treating a stale-but-unpublished row as
        // "serves nothing" made the planner release the node's OWN shards during
        // a heartbeat hiccup — a self-inflicted outage. A PREVIOUS process's
        // published list is still trusted, which is how a restart sheds the
        // larger share it no longer serves.
        const selfServedIds = selfHasPublished
            ? (selfIsThisProcess
                ? [...new Set([...selfRow.shardIds, ...ownedNow, ...this._owned])]
                : [...selfRow.shardIds])
            : [...new Set([...ownedNow, ...this._owned])];
        const effectiveNodes = nodes.filter(row => row.role !== this.role).concat([{
            role: this.role,
            nodeName: this.nodeName,
            ageMs: 0,
            shardIds: selfServedIds,
            stableSinceAgeMs: selfRow && selfRow.stableSinceAgeMs != null ? selfRow.stableSinceAgeMs : 0,
            maxShards: (selfRow && selfRow.maxShards) || this.config.maxPerNode,
            cpuPercent: selfRow ? selfRow.cpuPercent : null,
            ramMB: selfRow ? selfRow.ramMB : null,
            ramTotalMB: selfRow ? selfRow.ramTotalMB : null,
        }]);
        const fleet = planFleet({ assignments, nodes: effectiveNodes, plan, config: this.config });
        this._lastFleet = fleet;
        const myState = fleet.states.get(this.role)
            || { accepting: false, maxShards: this.config.maxPerNode, shardCount: ownedNow.size };

        // Announce a peer that just stopped heartbeating exactly once per
        // outage. The shards themselves are claimed further down; this line is
        // what makes the detection visible in the logs.
        const reclaimAfterMs = this.config.timing
            ? this.config.timing.reclaimAfterMs
            : Math.max(this.config.leaseMs, this.config.failureTimeoutMs);
        for (const [role, state] of fleet.states) {
            if (role === this.role) continue;
            if (state.known && state.alive) {
                this._knownRoles.add(role);
                this._deadRoles.delete(role);
                continue;
            }
            // Only a node we have actually seen alive can "expire"; an unknown
            // role at boot is not an outage.
            if (!this._knownRoles.has(role) || this._deadRoles.has(role)) continue;
            this._deadRoles.add(role);
            const ageSeconds = state.ageMs == null ? 'no heartbeat' : `${Math.round(state.ageMs / 1000)}s ago`;
            this.logger.warn(`[SHARD-FAILOVER] Node ${role} heartbeat expired (last seen ${ageSeconds}) — its shards become claimable when their lease lapses (${reclaimAfterMs}ms).`);
        }

        // 1. Request handovers for preferred shards a temporary owner is holding.
        const requested = [];
        if (this.config.failoverEnabled) {
            for (const handover of fleet.handovers) {
                if (handover.toRole !== this.role) continue;
                this._recovering.add(handover.shardId);
                const ok = await this.store.requestHandover(handover.shardId, {
                    fromRole: handover.fromRole,
                    toRole: this.role,
                }).catch(() => false);
                if (ok) {
                    requested.push(handover);
                    this.logger.log(`[SHARD-RECOVERY] Handover requested: shard ${handover.shardId} ${handover.fromRole} -> ${this.role}`);
                }
            }
        }

        // 2. Work out which target shards this node may claim.
        const targets = [];
        for (const [shardId, targetRole] of fleet.targets.entries()) {
            if (targetRole !== this.role) continue;
            const row = assignmentByShard.get(shardId);
            if (row && row.ownerRole === this.role) continue; // already ours: renew only
            if (row && row.ownerRole !== this.role) {
                const ownerState = fleet.states.get(row.ownerRole);
                const leaseLapsed = row.ageMs == null || row.ageMs > this.config.leaseMs;
                const ownerAlive = ownerState && ownerState.alive;
                const ownerServing = !ownerState || !Array.isArray(ownerState.shardIds)
                    || ownerState.shardIds.includes(shardId);
                // A live owner that is actually serving keeps its shard until it
                // releases (handover). An owner that is alive but whose own
                // heartbeat says it does not serve this shard has a stale row;
                // once its lease lapses the shard is reclaimable.
                if (ownerAlive && ownerServing) continue;
                if (!leaseLapsed) continue;
            }
            targets.push(shardId);
        }
        // A shard this process just gave up on is not a target for it, even
        // though the fleet plan still names it (the plan is derived from node
        // health, not from "this host failed to serve it").
        const allowedTargets = targets.filter(id => !skip.has(id));
        allowedTargets.sort((a, b) => a - b);

        const capacityLeft = Math.max(0, (myState.maxShards || this.config.maxPerNode) - ownedNow.size);
        let recoveryClaimsLeft = this.config.recoveryBatch;
        const claimTargets = [];
        for (const shardId of allowedTargets) {
            if (claimTargets.length >= capacityLeft) break;
            // Both a recovery handover and a degraded takeover squeeze extra load
            // onto a node, so both are rate-limited by SHARD_RECOVERY_BATCH. That
            // is what stops a fleet-wide CPU spike from turning into a recovery
            // storm the moment one node drops out.
            if (this._recovering.has(shardId) || (fleet.degradedShards && fleet.degradedShards.has(shardId))) {
                if (recoveryClaimsLeft <= 0) continue;
                recoveryClaimsLeft--;
            }
            claimTargets.push(shardId);
        }

        const owned = [];
        const added = [];
        const takenOver = [];
        const epochs = {};
        const events = [];
        for (const shardId of claimTargets) {
            const row = assignmentByShard.get(shardId);
            const preferredRole = this.preferredRoleFor(plan, shardId);
            const reason = !row ? 'preferred'
                : (row.ownerRole !== this.role && row.ownerRole ? 'failover' : 'preferred');
            const claimed = await this.store.claim(shardId, {
                role: this.role,
                nodeName: this.nodeName,
                preferredRole,
                reason,
                staleAfterMs: Math.max(this.config.leaseMs, this.config.failureTimeoutMs),
            });
            if (!claimed) continue;
            owned.push(shardId);
            added.push(shardId);
            epochs[shardId] = claimed.epoch;
            this._recovering.delete(shardId);
            if (row && row.ownerRole && row.ownerRole !== this.role) {
                takenOver.push(shardId);
                const fromRole = row.ownerRole;
                const fromState = fleet.states.get(fromRole);
                const cause = !fromState || !fromState.alive ? 'owner_unhealthy' : 'owner_not_serving';
                const degraded = Boolean(fleet.degradedShards && fleet.degradedShards.has(shardId));
                if (degraded) {
                    this.logger.warn(`[SHARD-FAILOVER] Shard ${shardId} DEGRADED takeover: ${fromRole} -> ${this.role} (${cause}) — no node was under the soft CPU/RAM threshold, so the least-loaded alive node took it to keep the shard served.`);
                } else {
                    this.logger.warn(`[SHARD-FAILOVER] Shard ${shardId} reassignment: ${fromRole} -> ${this.role} (${cause})`);
                }
                this.logger.log(`[SHARD-FAILOVER] Shard ${shardId} ownership acquired, epoch=${claimed.epoch}`);
                events.push({
                    type: degraded ? 'degraded_failover' : 'failover',
                    shardId, fromRole, toRole: this.role,
                    reason: row.assignmentReason || cause,
                });
            }
        }

        // 3. Keep every shard we still own (renew) — including ones the recovery
        //    batch limit deferred to a later tick.
        const selfServes = (shardId) => selfServedIds.includes(shardId);
        for (const shardId of ownedNow) {
            if (owned.includes(shardId)) continue;
            const row = assignmentByShard.get(shardId);
            // A restarted process with a smaller share must not keep renewing
            // rows it no longer serves.
            if (row && row.ownerRole === this.role && selfServes(shardId)) {
                owned.push(shardId);
                epochs[shardId] = row.epoch;
            }
        }

        // 4. Release shards we no longer serve.
        const released = [];
        const handoverReleases = [];
        for (const handover of fleet.handovers) {
            if (handover.fromRole !== this.role) continue;
            if (handoverReleases.length >= this.config.recoveryBatch) break;
            const toState = fleet.states.get(handover.toRole);
            if (!toState || !toState.reclaimReady) continue;
            handoverReleases.push(handover);
        }
        for (const handover of handoverReleases) {
            await this.store.release([handover.shardId], { role: this.role }).catch(() => {});
            const idx = owned.indexOf(handover.shardId);
            if (idx >= 0) owned.splice(idx, 1);
            delete epochs[handover.shardId];
            released.push(handover.shardId);
            this.logger.log(`[SHARD-RECOVERY] Handover accepted: shard ${handover.shardId} released by ${this.role} for preferred owner ${handover.toRole}`);
            events.push({
                type: 'recovery', shardId: handover.shardId, fromRole: this.role,
                toRole: handover.toRole, reason: 'preferred_recovery',
            });
        }
        for (const release of fleet.releases) {
            if (release.fromRole !== this.role) continue;
            if (released.includes(release.shardId)) continue;
            await this.store.release([release.shardId], { role: this.role }).catch(() => {});
            const idx = owned.indexOf(release.shardId);
            if (idx >= 0) owned.splice(idx, 1);
            delete epochs[release.shardId];
            released.push(release.shardId);
        }
        // Lapsed rows this role still owns but this process is not serving (a
        // restart that came back with a smaller share). Only LAPSED rows: a
        // second process that mistakenly shares this role must never release a
        // shard its twin is actively serving.
        const orphaned = assignments
            .filter(row => row.ownerRole === this.role
                && !owned.includes(row.shardId)
                && (row.ageMs == null || row.ageMs > this.config.leaseMs))
            .map(row => row.shardId);
        if (orphaned.length) {
            await this.store.release(orphaned, { role: this.role }).catch(() => {});
            for (const shardId of orphaned) {
                delete epochs[shardId];
                if (!released.includes(shardId)) released.push(shardId);
            }
        }

        this._owned = owned.sort((a, b) => a - b);
        this._epochs = new Map(Object.entries(epochs).map(([id, epoch]) => [Number(id), Number(epoch)]));
        // Renew every shard we keep. Without this the lease lapses while the
        // owner is perfectly healthy, and verification would eventually drop a
        // shard that is still being served.
        if (this._owned.length) {
            await this.store.renew(this._owned, { role: this.role }).catch(() => {});
        }

        // 5. Diagnostics. Capacity exhaustion is logged once per shard per
        //    minute, and only by the preferred node (one writer, no storm).
        const now = Date.now();
        // The preferred node normally reports its own blocked shards (one
        // writer, no storm). When that node is DOWN nobody would report them, so
        // the first healthy node in the plan order takes over the reporting.
        const reporterRole = fleet.order.find((role) => {
            const state = fleet.states.get(role);
            return state && state.alive;
        }) || null;
        for (const exhausted of fleet.capacityExhausted) {
            const preferredState = exhausted.preferredRole ? fleet.states.get(exhausted.preferredRole) : null;
            const preferredAlive = Boolean(preferredState && preferredState.alive);
            if (preferredAlive) {
                if (exhausted.preferredRole !== this.role) continue;
            } else if (reporterRole !== this.role) {
                continue;
            }
            const last = this._lastCapacityEventAt.get(exhausted.shardId) || 0;
            if (now - last < 60000) continue;
            this._lastCapacityEventAt.set(exhausted.shardId, now);
            this.logger.warn(`[SHARD-FAILOVER] Shard ${exhausted.shardId} blocked: ${exhausted.reason || 'capacity_exhausted'} (preferred=${exhausted.preferredRole || '-'} current=${exhausted.currentRole || '-'}) — keeping existing ownership; retrying next cycle. Raise SHARD_MAX_PER_NODE or reduce per-node load.`);
            events.push({
                type: 'capacity_exhausted', shardId: exhausted.shardId,
                fromRole: exhausted.currentRole || null,
                toRole: exhausted.preferredRole || null,
                reason: exhausted.reason,
            });
        }
        for (const event of events) {
            await this.store.recordEvent(event).catch(() => {});
        }

        const removed = [...ownedNow].filter(id => !this._owned.includes(id));
        const reason = !this._owned.length
            ? 'no_shards_available'
            : (takenOver.length ? 'takeover' : (requested.length ? 'recovery_requested' : 'plan'));
        return {
            shardIds: [...this._owned],
            plan,
            owned: [...this._owned],
            takenOver,
            released,
            added,
            removed,
            handovers: requested,
            failovers: fleet.failovers,
            capacityExhausted: fleet.capacityExhausted,
            degradedTakeovers: (fleet.degradedTakeovers || []).filter(entry => entry.toRole === this.role),
            epochs: Object.fromEntries(this._epochs),
            reason,
            changed: added.length > 0 || removed.length > 0 || released.length > 0,
        };
    }

    /** Refresh the lease on the shards we hold (called from the heartbeat). */
    async renew() {
        if (!this._owned.length) return [];
        await this.store.renew(this._owned, { role: this.role });
        return [...this._owned];
    }

    /**
     * Verify that this node still owns the shards it is serving. Returns the
     * shards that must be dropped (owner changed, epoch changed, or the lease
     * expired). A DB read failure returns `{ ok: false }` and drops nothing:
     * with the registry unreachable no new claim can succeed, so keeping the
     * last verified ownership cannot create a duplicate.
     */
    async verifyOwnership(shardIds = this._owned, { assignments = null } = {}) {
        if (!shardIds.length) return { ok: true, lost: [] };
        try {
            const rows = assignments || await this.store.listAssignments();
            const byShard = new Map(rows.map(row => [row.shardId, row]));
            const lost = [];
            for (const shardId of shardIds) {
                const row = byShard.get(shardId);
                if (!row) { lost.push(shardId); continue; }
                if (row.ownerRole !== this.role) { lost.push(shardId); continue; }
                const expected = this._epochs.get(shardId);
                if (expected != null && Number(row.epoch) !== Number(expected)) { lost.push(shardId); continue; }
                if (row.ageMs != null && row.ageMs > this.config.leaseMs * 2) { lost.push(shardId); }
            }
            return { ok: true, lost };
        } catch (err) {
            return { ok: false, lost: [], error: err.message };
        }
    }

    /** Release specific shards (fencing, shard failure, gateway adopt failure). */
    async releaseShards(shardIds = []) {
        const ids = [...new Set(shardIds.map(Number).filter(Number.isInteger))];
        if (!ids.length) return [];
        this._owned = this._owned.filter(id => !ids.includes(id));
        for (const id of ids) this._epochs.delete(id);
        await this.store.release(ids, { role: this.role }).catch(() => {});
        return ids;
    }

    /** Release everything (graceful shutdown) so a peer can pick it up fast. */
    async release() {
        const held = [...this._owned];
        this._owned = [];
        this._epochs.clear();
        if (held.length) await this.store.release(held, { role: this.role }).catch(() => {});
        return held;
    }

    /** Snapshot for the status surfaces (nodes + shard ownership). */
    async snapshot() {
        const [assignments, nodes] = await Promise.all([
            this.store.listAssignments(),
            this.store.listNodes(),
        ]);
        const plan = this.plan();
        // This process is alive by definition, even before its first heartbeat
        // has been written. Treat the local row as fresh and (until the
        // heartbeat publishes stable_since) not yet recovery-stable, so an
        // initial claim works while a post-restart reclaim still waits.
        const selfRow = nodes.find(row => row.role === this.role);
        const ownedNow = new Set(assignments.filter(row => row.ownerRole === this.role).map(row => row.shardId));
        // If the heartbeat is from THIS process, merge in the shards we have
        // claimed but not yet published (the heartbeat is up to 30s old). If it
        // is from a PREVIOUS process with the same role, trust its published
        // list — that is how a restarted node releases the larger share it no
        // longer serves.
        const selfIsThisProcess = selfRow && Number(selfRow.pid) === process.pid;
        const selfHasPublished = selfRow && Array.isArray(selfRow.shardIds);
        const selfServedIds = selfHasPublished
            ? (selfIsThisProcess
                ? [...new Set([...selfRow.shardIds, ...ownedNow, ...this._owned])]
                : [...selfRow.shardIds])
            : [...new Set([...ownedNow, ...this._owned])];
        const effectiveNodes = nodes.filter(row => row.role !== this.role).concat([{
            role: this.role,
            nodeName: this.nodeName,
            ageMs: 0,
            shardIds: selfServedIds,
            stableSinceAgeMs: selfRow && selfRow.stableSinceAgeMs != null ? selfRow.stableSinceAgeMs : 0,
            maxShards: (selfRow && selfRow.maxShards) || this.config.maxPerNode,
            cpuPercent: selfRow ? selfRow.cpuPercent : null,
            ramMB: selfRow ? selfRow.ramMB : null,
            ramTotalMB: selfRow ? selfRow.ramTotalMB : null,
        }]);
        const fleet = planFleet({ assignments, nodes: effectiveNodes, plan, config: this.config });
        return {
            plan: plan.plan,
            order: plan.order,
            shardCount: plan.shardCount,
            assignments,
            nodes,
            owners: Object.fromEntries([...ownershipMap(plan.plan)].map(([shardId, role]) => [shardId, role])),
            targets: Object.fromEntries(fleet.targets),
            owned: [...this._owned],
            epochs: Object.fromEntries(this._epochs),
        };
    }
}

/**
 * In-memory store used by tests and by a single-process fallback. It models the
 * exact semantics of the Postgres store: an unexpired claim cannot be taken,
 * epochs increment on owner change, and the preferred owner survives failover.
 */
class MemoryShardStore {
    constructor({ now = () => Date.now() } = {}) {
        this.now = now;
        this.assignments = new Map();
        this.nodes = new Map();
        this.events = [];
    }

    /** Nothing to migrate in memory, but the store contract stays uniform. */
    async ensureTables() {}

    setNode(role, {
        nodeName = role,
        ageMs = 0,
        pid = null,
        shardIds = null,
        stableSinceAgeMs = null,
        maxShards = null,
        globalShardCount = null,
        cpuPercent = null,
        ramMB = null,
        ramTotalMB = null,
    } = {}) {
        this.nodes.set(role, {
            role, nodeName, pid, shardIds,
            stableSince: stableSinceAgeMs == null ? null : this.now() - stableSinceAgeMs,
            maxShards, globalShardCount, cpuPercent, ramMB, ramTotalMB,
            lastHeartbeat: this.now() - ageMs,
        });
        return this;
    }

    removeNode(role) {
        this.nodes.delete(role);
        return this;
    }

    async listNodes() {
        return [...this.nodes.values()].map(n => ({
            role: n.role,
            nodeName: n.nodeName,
            shardIds: n.shardIds == null ? null : [...n.shardIds],
            pid: n.pid,
            ageMs: Math.max(0, this.now() - n.lastHeartbeat),
            stableSinceAgeMs: n.stableSince == null ? null : Math.max(0, this.now() - n.stableSince),
            maxShards: n.maxShards,
            globalShardCount: n.globalShardCount,
            cpuPercent: n.cpuPercent,
            ramMB: n.ramMB,
            ramTotalMB: n.ramTotalMB,
            shardCount: n.shardIds == null ? null : n.shardIds.length,
        }));
    }

    async listAssignments() {
        return [...this.assignments.values()].map(a => ({
            shardId: a.shardId,
            ownerRole: a.ownerRole,
            ownerNode: a.ownerNode,
            preferredRole: a.preferredRole || null,
            epoch: a.epoch,
            assignmentReason: a.assignmentReason || null,
            recoveryStatus: a.recoveryStatus || null,
            assignedAt: a.assignedAt,
            ageMs: Math.max(0, this.now() - a.renewedAt),
        }));
    }

    async claim(shardId, { role, nodeName, preferredRole = null, reason = 'preferred', staleAfterMs }) {
        const existing = this.assignments.get(shardId);
        if (existing && existing.ownerRole !== role && this.now() - existing.renewedAt <= staleAfterMs) {
            return null;
        }
        const sameOwner = existing && existing.ownerRole === role;
        const row = {
            shardId,
            ownerRole: role,
            ownerNode: nodeName,
            preferredRole: (existing && existing.preferredRole) || preferredRole || role,
            epoch: sameOwner ? existing.epoch : (existing?.epoch || 0) + 1,
            assignmentReason: sameOwner ? (existing.assignmentReason || reason) : reason,
            recoveryStatus: sameOwner ? (existing.recoveryStatus || null) : null,
            assignedAt: sameOwner ? existing.assignedAt : this.now(),
            renewedAt: this.now(),
        };
        this.assignments.set(shardId, row);
        return { ok: true, shardId, ownerRole: role, epoch: row.epoch };
    }

    async renew(shardIds, { role }) {
        let count = 0;
        for (const shardId of shardIds) {
            const row = this.assignments.get(shardId);
            if (row && row.ownerRole === role) { row.renewedAt = this.now(); count++; }
        }
        return count;
    }

    async release(shardIds, { role }) {
        let count = 0;
        for (const shardId of shardIds) {
            const row = this.assignments.get(shardId);
            if (!row || row.ownerRole !== role) continue;
            // Keep the row (and its epoch) so a later claim increments the
            // fencing generation instead of restarting at 1. An empty owner
            // means "unowned"; the preferred owner is preserved.
            row.ownerRole = '';
            row.ownerNode = '';
            row.recoveryStatus = null;
            row.renewedAt = 0;
            count++;
        }
        return count;
    }

    async requestHandover(shardId, { fromRole, toRole }) {
        const row = this.assignments.get(shardId);
        if (!row || row.ownerRole !== fromRole || row.ownerRole === toRole) return false;
        row.recoveryStatus = 'requested';
        return true;
    }

    async recordEvent(event) {
        this.events.push({ ...event, at: this.now() });
    }

    async listEvents(limit = 50) {
        return this.events.slice(-limit).reverse();
    }
}

module.exports = { ShardCoordinator, MemoryShardStore };
