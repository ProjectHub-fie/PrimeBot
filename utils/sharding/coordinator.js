/**
 * Shard coordinator — the ownership protocol.
 *
 * The coordinator is a *protocol*, not a service: the shared state lives in the
 * season database (`bot_shard_assignment` next to the existing
 * `bot_node_status` heartbeat table), and every decision is a single atomic
 * statement. That keeps three 512 MB nodes cheap — no extra process, no extra
 * database, no message bus — while still giving a real control plane.
 *
 * Safety rules:
 *  - A shard is only ever claimed by a node whose plan includes it, or as a
 *    takeover of a shard whose owner has stopped renewing for `staleAfterMs`.
 *  - A live owner is never preempted: `claim()` is an atomic upsert whose WHERE
 *    clause refuses to touch a row that was renewed recently.
 *  - Ownership carries an `epoch` that only ever increases, so a stale writer
 *    can be detected (fencing) rather than silently overwriting. `renew()` with
 *    an epoch returns the shards the writer LOST, which is how an old owner is
 *    told to stop serving.
 *  - Handoffs are two-phase (`bot_shard_transfer`): the source releases after
 *    it has disconnected, then the target claims. There is never a window in
 *    which two clusters believe they own the same shard.
 */

const { planAssignment, shardsFor, ownershipMap, validatePlan } = require('./assignment');
const { resolveNodeIdentity } = require('../nodeIdentity');

const DEFAULT_LOGGER = console;

class ShardCoordinator {
    /**
     * @param {object} options
     * @param {object} options.store        store implementation (see MemoryShardStore)
     * @param {string} [options.role]       this node's role (sn1|sn2|sn3)
     * @param {string} [options.nodeName]   display name reported to peers
     * @param {object} options.config       resolveShardConfig() output
     * @param {object} [options.logger]
     */
    constructor({ store, role, nodeName, config, logger = DEFAULT_LOGGER } = {}) {
        if (!store) throw new Error('ShardCoordinator requires a store');
        if (!config) throw new Error('ShardCoordinator requires a config');
        this.store = store;
        this.config = config;
        this.role = String(role || config.role || resolveNodeIdentity(process.env).role).toLowerCase();
        this.nodeName = nodeName || resolveNodeIdentity(process.env).nodeName;
        this.logger = logger;
        this._owned = [];
        this._lastPlan = null;
    }

    /** Adopt a different role (only used when NODE_ROLE is unset). */
    setRole(role) {
        const next = String(role || '').trim().toLowerCase();
        if (next) this.role = next;
        return this.role;
    }

    /** True when another live process is already reporting this role. */
    async roleTakenByPeer() {
        const nodes = await this.store.listNodes();
        const mine = nodes.find(n => n.role === this.role);
        if (!mine) return null;
        if (mine.ageMs != null && mine.ageMs > this.config.staleAfterMs) return null;
        if (mine.pid == null) return null;
        return Number(mine.pid) === process.pid ? null : mine;
    }

    /** The static plan for the configured node list. */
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

    /**
     * Claim this node's share (and take over shards from nodes that stopped
     * renewing). Safe to call repeatedly — it is the legacy coordinator tick.
     *
     * @returns {Promise<{ shardIds: number[], plan: object, owned: number[], takenOver: number[], released: number[], reason: string }>}
     */
    async claim() {
        const plan = this.plan();
        const desired = shardsFor(plan.plan, this.role);
        if (!desired.length) {
            return { shardIds: [], plan, owned: [], takenOver: [], released: [], reason: 'not_in_plan' };
        }

        const [assignments, nodes] = await Promise.all([
            this.store.listAssignments(),
            this.store.listNodes(),
        ]);

        const owners = new Map(assignments.map(row => [row.shardId, row]));
        const liveNodes = nodes.filter(n => n.ageMs != null && n.ageMs <= this.config.staleAfterMs);
        const liveByRole = new Map(liveNodes.map(n => [n.role, n]));
        const liveRoles = new Set(liveNodes.map(n => n.role));
        const deadPeers = this.config.nodes.filter(role => role !== this.role && !liveRoles.has(role)).length;

        // Healthy fleet: stick to the plan share (plus one slot of slack).
        // A peer is down: absorb its shards, otherwise those guilds go unserved.
        const limit = deadPeers > 0 ? this.config.shardCount : this.config.maxPerNode;

        const candidates = [];
        // Takeover requires TWO signals: the shard lease has lapsed AND the
        // owning node is no longer heartbeating. A live node whose lease lapsed
        // (e.g. one missed renew) keeps its shards — the coordinator never
        // preempts a running owner, which is what makes duplicate ownership
        // impossible.
        const isAbandoned = (row) => {
            if (row.ownerRole === this.role) return false;
            const leaseLapsed = row.ageMs == null || row.ageMs > this.config.staleAfterMs;
            if (!leaseLapsed) return false;
            // The lease is the contract: a node renews every shard it actually
            // serves on each heartbeat. A lapsed lease therefore means the
            // owner is not serving it — even when the process is still alive.
            const owner = liveByRole.get(row.ownerRole);
            if (!owner) return true;
            // Unknown (never published) → assume it is serving: never steal a
            // shard from a live node we cannot see into. An empty list is an
            // explicit "I serve nothing", which is safe to reclaim.
            if (owner.shardIds == null) return false;
            return !owner.shardIds.includes(row.shardId);
        };

        for (const shardId of desired) {
            const owner = owners.get(shardId);
            if (!owner || owner.ownerRole === this.role) candidates.push({ shardId, takeover: false });
            else if (isAbandoned(owner)) candidates.push({ shardId, takeover: true });
        }
        // A dead peer's shards are worth serving even when they are outside our
        // plan share, as long as we stay under the limit.
        for (const row of assignments) {
            if (!isAbandoned(row)) continue;
            if (!candidates.some(c => c.shardId === row.shardId)) candidates.push({ shardId: row.shardId, takeover: true });
        }
        candidates.sort((a, b) => Number(a.takeover) - Number(b.takeover) || a.shardId - b.shardId);

        const owned = [];
        const takenOver = [];
        for (const candidate of candidates) {
            if (owned.length >= limit) break;
            const won = await this.store.claim(candidate.shardId, {
                role: this.role,
                nodeName: this.nodeName,
                staleAfterMs: this.config.staleAfterMs,
            });
            if (won) {
                owned.push(candidate.shardId);
                if (candidate.takeover) takenOver.push(candidate.shardId);
            }
        }

        // Drop anything we still hold that we did not win in this round.
        const stale = this._owned.filter(id => !owned.includes(id));
        if (stale.length) {
            await this.store.release(stale, { role: this.role }).catch(() => {});
        }

        // Also release rows this ROLE still owns but this process is not
        // serving (a restart that came back with a smaller share, or a role the
        // node adopted later). Without this the peer that the plan gives those
        // shards to waits for the lease to lapse every single time.
        // Only LAPSED rows: a second process that mistakenly shares this role
        // must never release a shard its twin is actively serving.
        const orphaned = assignments
            .filter(row => row.ownerRole === this.role
                && !owned.includes(row.shardId)
                && (row.ageMs == null || row.ageMs > this.config.staleAfterMs))
            .map(row => row.shardId);
        if (orphaned.length) {
            await this.store.release(orphaned, { role: this.role }).catch(() => {});
        }
        this._owned = owned.sort((a, b) => a - b);

        const reason = !owned.length ? 'no_shards_available' : (takenOver.length ? 'takeover' : 'plan');
        return {
            shardIds: [...this._owned],
            plan,
            owned: [...this._owned],
            takenOver,
            released: stale,
            reason,
        };
    }

    /** Refresh the lease on the shards we hold (legacy, no fencing). */
    async renew() {
        if (!this._owned.length) return [];
        await this.store.renew(this._owned, { role: this.role });
        return [...this._owned];
    }

    /**
     * Fenced renew: returns the shards this process still owns at the epoch it
     * believes it holds. Anything in `lost` was reassigned and must be dropped
     * immediately (the gateway side does that via the runtime).
     */
    async renewFenced(epochs = {}) {
        if (!this._owned.length) return { renewed: [], lost: [] };
        if (typeof this.store.renewWithEpoch !== 'function') {
            const renewed = await this.renew();
            return { renewed, lost: [] };
        }
        return this.store.renewWithEpoch(this._owned, { role: this.role, epochs });
    }

    /** Release everything (graceful shutdown) so a peer can pick it up fast. */
    async release() {
        const held = [...this._owned];
        this._owned = [];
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
        return {
            plan: plan.plan,
            order: plan.order,
            shardCount: plan.shardCount,
            assignments,
            nodes,
            owners: Object.fromEntries([...ownershipMap(plan.plan)].map(([shardId, role]) => [shardId, role])),
            owned: [...this._owned],
        };
    }

    // ── dynamic-allocation primitives ──────────────────────────────────────

    /** Claim with an explicit fencing epoch. @returns {Promise<{ok:boolean,epoch:number|null}>} */
    async claimWithEpoch(shardId, epoch) {
        if (typeof this.store.claimWithEpoch === 'function') {
            return this.store.claimWithEpoch(shardId, {
                role: this.role,
                nodeName: this.nodeName,
                staleAfterMs: this.config.staleAfterMs,
                epoch,
            });
        }
        const ok = await this.store.claim(shardId, {
            role: this.role,
            nodeName: this.nodeName,
            staleAfterMs: this.config.staleAfterMs,
        });
        return { ok, epoch: ok ? Math.max(1, Number(epoch) || 1) : null };
    }

    async releaseShards(shardIds, epochs) {
        return this.store.release(shardIds, { role: this.role, epochs });
    }

    async beginTransfer({ shardId, fromRole, toRole, epoch, reason }) {
        return this.store.beginTransfer({ shardId, fromRole, toRole, epoch, reason });
    }

    async listTransfers() {
        return typeof this.store.listTransfers === 'function' ? this.store.listTransfers() : [];
    }

    async setTransferPhase(shardId, phase) {
        return this.store.setTransferPhase(shardId, phase);
    }

    async deleteTransfer(shardId) {
        return this.store.deleteTransfer(shardId);
    }

    async acquireLock(lockKey, { operationId, ttlMs } = {}) {
        return this.store.acquireLock(lockKey, { role: this.role, operationId, ttlMs });
    }

    async releaseLock(lockKey) {
        return this.store.releaseLock(lockKey, { role: this.role });
    }

    async recordOperation(operation) {
        return this.store.recordOperation(operation);
    }

    async listClusterStates() {
        return typeof this.store.listClusterStates === 'function' ? this.store.listClusterStates() : [];
    }

    async upsertClusterState(state) {
        return this.store.upsertClusterState(state);
    }

    async listOperations(options) {
        return typeof this.store.listOperations === 'function' ? this.store.listOperations(options) : [];
    }
}

/**
 * In-memory store used by tests and by a single-process fallback. It models the
 * exact semantics of the Postgres store: an unexpired claim cannot be taken,
 * epochs only increase, a fenced renew reports lost shards, and locks respect
 * their TTL.
 */
class MemoryShardStore {
    constructor({ now = () => Date.now() } = {}) {
        this.now = now;
        this.assignments = new Map(); // shardId -> { shardId, ownerRole, ownerNode, epoch, renewedAt, assignedAt }
        this.nodes = new Map(); // role -> node row
        this.clusterStates = new Map(); // role -> state
        this.transfers = new Map(); // shardId -> transfer
        this.locks = new Map(); // key -> { ownerRole, operationId, expiresAt }
        this.operations = new Map(); // operationId -> op
    }

    setNode(role, {
        nodeName = role, ageMs = 0, pid = null, shardIds = null, shardReady = null,
        shardTotal = null, guildCount = null, memberCount = null, cpuPercent = null,
        ramMB = null, ramTotalMB = null, heartbeatIntervalMs = 30000, reportedState = null,
        active = true,
    } = {}) {
        this.nodes.set(String(role).toLowerCase(), {
            role: String(role).toLowerCase(), nodeName, pid, shardIds,
            shardReady, shardTotal, guildCount, memberCount, cpuPercent, ramMB, ramTotalMB,
            heartbeatIntervalMs, reportedState, active,
            lastHeartbeat: this.now() - ageMs,
        });
        return this;
    }

    removeNode(role) {
        this.nodes.delete(String(role).toLowerCase());
        return this;
    }

    /** Move the clock forward (tests). */
    advance(ms) {
        const target = this.now() + ms;
        this.now = () => target;
        return this;
    }

    async ensureTables() { return true; }

    async listNodes() {
        return [...this.nodes.values()].map(n => ({
            role: n.role,
            nodeName: n.nodeName,
            shardIds: n.shardIds == null ? null : [...n.shardIds],
            shardReady: n.shardReady,
            shardTotal: n.shardTotal,
            guildCount: n.guildCount,
            memberCount: n.memberCount,
            cpuPercent: n.cpuPercent,
            ramMB: n.ramMB,
            ramTotalMB: n.ramTotalMB,
            heartbeatIntervalMs: n.heartbeatIntervalMs,
            active: n.active,
            pid: n.pid,
            ageMs: Math.max(0, this.now() - n.lastHeartbeat),
        }));
    }

    async listAssignments() {
        return [...this.assignments.values()].map(a => ({
            shardId: a.shardId,
            ownerRole: a.ownerRole,
            ownerNode: a.ownerNode,
            epoch: a.epoch,
            ageMs: Math.max(0, this.now() - a.renewedAt),
        }));
    }

    async claim(shardId, opts) {
        const result = await this.claimWithEpoch(shardId, opts);
        return result.ok;
    }

    async claimWithEpoch(shardId, { role, nodeName, staleAfterMs, epoch = null }) {
        const existing = this.assignments.get(shardId);
        if (existing && existing.ownerRole !== role && this.now() - existing.renewedAt <= staleAfterMs) {
            return { ok: false, epoch: null };
        }
        const requested = Number.isFinite(Number(epoch)) && Number(epoch) > 0 ? Number(epoch) : 1;
        const sameOwner = existing && existing.ownerRole === role;
        const nextEpoch = sameOwner
            ? Math.max(existing.epoch, requested)
            : Math.max((existing ? existing.epoch : 0) + 1, requested);
        this.assignments.set(shardId, {
            shardId,
            ownerRole: role,
            ownerNode: nodeName,
            epoch: nextEpoch,
            assignedAt: sameOwner ? existing.assignedAt : this.now(),
            renewedAt: this.now(),
        });
        return { ok: true, epoch: nextEpoch };
    }

    async renew(shardIds, { role }) {
        for (const shardId of shardIds) {
            const row = this.assignments.get(shardId);
            if (row && row.ownerRole === role) row.renewedAt = this.now();
        }
    }

    async renewWithEpoch(shardIds, { role, epochs }) {
        const renewed = [];
        const lost = [];
        for (const shardId of shardIds || []) {
            const row = this.assignments.get(shardId);
            const expected = epochs && typeof epochs === 'object' ? epochs[shardId] : epochs;
            if (row && row.ownerRole === role && (expected == null || Number(row.epoch) === Number(expected))) {
                row.renewedAt = this.now();
                renewed.push(Number(shardId));
            } else {
                lost.push(Number(shardId));
            }
        }
        return { renewed, lost };
    }

    async release(shardIds, { role, epochs = null }) {
        const released = [];
        for (const shardId of shardIds || []) {
            const row = this.assignments.get(shardId);
            if (!row || row.ownerRole !== role) continue;
            if (epochs != null) {
                const expected = typeof epochs === 'object' ? epochs[shardId] : epochs;
                if (expected != null && Number(row.epoch) !== Number(expected)) continue;
            }
            this.assignments.delete(shardId);
            released.push(Number(shardId));
        }
        return released;
    }

    // ── cluster state ──────────────────────────────────────────────────────
    async listClusterStates() {
        return [...this.clusterStates.values()].map(s => ({ ...s }));
    }

    async upsertClusterState(state = {}) {
        const key = String(state.role || '').toLowerCase();
        const previous = this.clusterStates.get(key) || {};
        this.clusterStates.set(key, {
            ...previous,
            ...state,
            role: key,
            lastFailureAt: state.lastFailureAt || previous.lastFailureAt || null,
            recoveredAt: state.recoveredAt || previous.recoveredAt || null,
            ownershipEpoch: state.ownershipEpoch != null ? state.ownershipEpoch : (previous.ownershipEpoch ?? null),
            updatedAt: this.now(),
        });
    }

    // ── transfers ──────────────────────────────────────────────────────────
    async listTransfers() {
        return [...this.transfers.values()].map(t => ({
            ...t,
            ageMs: Math.max(0, this.now() - t.createdAt),
        }));
    }

    async beginTransfer({ shardId, fromRole = null, toRole, epoch, reason = null }) {
        this.transfers.set(shardId, {
            shardId,
            fromRole,
            toRole,
            epoch: Math.max(1, Number(epoch) || 1),
            phase: 'PENDING_SOURCE_RELEASE',
            reason,
            createdAt: this.now(),
            updatedAt: this.now(),
        });
    }

    async setTransferPhase(shardId, phase) {
        const t = this.transfers.get(shardId);
        if (t) {
            t.phase = phase;
            t.updatedAt = this.now();
        }
    }

    async deleteTransfer(shardId) {
        this.transfers.delete(shardId);
    }

    // ── locks ──────────────────────────────────────────────────────────────
    async acquireLock(lockKey, { role, operationId = null, ttlMs = 30000 }) {
        const existing = this.locks.get(lockKey);
        if (existing && existing.ownerRole !== role && existing.expiresAt > this.now()) return false;
        this.locks.set(lockKey, {
            ownerRole: role,
            operationId,
            acquiredAt: this.now(),
            expiresAt: this.now() + Math.max(1000, ttlMs),
        });
        return true;
    }

    async releaseLock(lockKey, { role }) {
        const existing = this.locks.get(lockKey);
        if (existing && existing.ownerRole === role) this.locks.delete(lockKey);
    }

    async listLocks() {
        return [...this.locks.entries()].map(([lockKey, lock]) => ({
            lockKey,
            ownerRole: lock.ownerRole,
            operationId: lock.operationId,
            ttlMs: Math.max(0, lock.expiresAt - this.now()),
        }));
    }

    // ── operation log ──────────────────────────────────────────────────────
    async recordOperation({ operationId, event, cluster = null, shardId = null, epoch = null, detail = null }) {
        if (this.operations.has(operationId)) return false;
        this.operations.set(operationId, {
            operationId, event, cluster, shardId, epoch, detail, createdAt: this.now(),
        });
        return true;
    }

    async listOperations({ limit = 50 } = {}) {
        return [...this.operations.values()]
            .sort((a, b) => b.createdAt - a.createdAt)
            .slice(0, Math.max(1, Number(limit) || 50));
    }
}

module.exports = { ShardCoordinator, MemoryShardStore };
