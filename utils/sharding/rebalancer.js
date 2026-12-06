/**
 * Dynamic shard rebalancer.
 *
 * One tick per process (driven by the runtime's single monitor timer) does:
 *
 *   1. classify every configured cluster (heartbeats + lease evidence),
 *   2. publish this process's own state,
 *   3. drive any in-flight handoff (source releases → target claims),
 *   4. plan a capacity-aware target and start at most one new move,
 *   5. renew this process's leases with fencing and drop anything it lost.
 *
 * The tick is idempotent and serialised: every mutation is an atomic store
 * call, and a DB-backed operation lock ensures only one cluster starts a move
 * at a time. A crashed/hung tick leaves nothing half-applied — the transfer row
 * is the state, so the next tick (on any node) continues from there.
 *
 * Nothing here touches Discord directly. It talks to an `applier` supplied by
 * the runtime, which performs the actual gateway reshard and reports readiness.
 */

const { planAssignment, shardsFor } = require('./assignment');
const { planShards } = require('./planner');
const { HealthTracker } = require('./health');
const { loadScore, CAPACITY_DEFAULTS } = require('./capacity');
const { createShardLogger, NOOP_LOGGER } = require('./log');

const DEFAULTS = Object.freeze({
    // Rolling reassignment: at most one shard moves per cooldown window.
    maxMovesPerRound: 1,
    rebalanceCooldownMs: 60000,
    // A shard that just moved is left alone for this long, so a flapping host
    // cannot ping-pong the same shard.
    shardCooldownMs: 300000,
    // A handoff that has not completed in this long is escalated (or dropped).
    transferTimeoutMs: 300000,
    // How long after boot a never-heartbeated peer is still assumed to be
    // starting up (so simultaneous boots converge without churn).
    bootGraceMs: 120000,
    // A gateway reconnect is routine. A cluster that reports CONNECTING keeps
    // its shards for this long before its work is considered at risk.
    connectingGraceMs: 60000,
    lockTtlMs: 45000,
    // If a node cannot reach the store to renew its leases for this long it can
    // no longer PROVE it still owns them. It stops serving (self-fence) rather
    // than risk a second owner: a survivor may claim once the lease (90s)
    // lapses, so this must stay below the lease. 0 disables self-fencing.
    renewFenceGraceMs: 60000,
    // Give up on a shard this many times, then park it for a cooldown.
    maxApplyAttempts: 3,
    // How many dead-cluster shards one node reclaims in a single batch. The
    // batch becomes ONE gateway reshard (discord.js paces the identifies), so
    // absorbing a whole dead node takes seconds, not one move per cooldown.
    failoverMaxMoves: 8,
    // Number of shards a cluster may serve. 0 = derive from the fleet size.
    maxPerNode: 0,
    // Capacity threshold for "a shard moved for capacity reasons".
    threshold: 1,
});

const TRANSFER_PHASES = Object.freeze({
    PENDING_SOURCE_RELEASE: 'PENDING_SOURCE_RELEASE',
    PENDING_TARGET_READY: 'PENDING_TARGET_READY',
    DONE: 'DONE',
});

class ShardRebalancer {
    /**
     * @param {object} options
     * @param {object} options.store        PostgresShardStore or MemoryShardStore
     * @param {object} options.coordinator  ShardCoordinator
     * @param {object} options.config       resolveShardConfig() output
     * @param {string} options.role         this process's role
     * @param {string} [options.nodeName]
     * @param {object} options.applier      gateway adapter (see file header)
     * @param {object} [options.logger]     structured logger
     * @param {function} [options.now]
     * @param {object} [options.options]    tuning overrides
     */
    constructor({
        store, coordinator, config, role, nodeName = null, applier = null,
        logger = NOOP_LOGGER, now = () => Date.now(), options = {},
    } = {}) {
        if (!store) throw new Error('ShardRebalancer requires a store');
        if (!coordinator) throw new Error('ShardRebalancer requires a coordinator');
        if (!config) throw new Error('ShardRebalancer requires a config');
        this.store = store;
        this.coordinator = coordinator;
        this.config = config;
        this.role = String(role || config.role).toLowerCase();
        this.nodeName = nodeName;
        this.applier = applier;
        this.logger = logger;
        this.now = now;
        this.options = { ...DEFAULTS, ...options };
        const fenceEnv = process.env.SHARD_RENEW_FENCE_GRACE_MS;
        if (fenceEnv != null && String(fenceEnv).trim() !== '') {
            this.options.renewFenceGraceMs = Math.max(0, Number(fenceEnv) || 0);
        } else if (options.renewFenceGraceMs == null) {
            // Must stay below the lease so the old owner stops before a survivor
            // can claim the lapsed lease.
            this.options.renewFenceGraceMs = Math.max(
                2 * this.config.heartbeatMs,
                Math.min(60000, this.config.leaseMs - this.config.heartbeatMs),
            );
        }

        this.health = new HealthTracker({
            confirmations: Number(process.env.SHARD_FAILURE_CONFIRMATIONS || process.env.SHARD_CONFIRMATIONS) || 2,
            recoveryStabilizeMs: Number(process.env.SHARD_RECOVERY_STABILIZE_MS) || 60000,
            staleFactor: Number(process.env.SHARD_STALE_FACTOR) || 3,
            offlineFactor: Number(process.env.SHARD_OFFLINE_FACTOR) || (config.fastFailover ? 3 : 6),
        });

        this.startedAt = this.now();
        this._ticking = false;
        this._lastMoveAt = 0;
        this._lastMoveByShard = new Map();
        this._lastCapacityLog = 0;
        this._renewFailingSince = null;
        this._capacityExhausted = false;
        this._reportedState = 'CONNECTING';
        this._busy = false;
        this._applyAttempts = new Map();
        this._failedShards = new Map(); // shardId -> retry-after timestamp
        this._connectingSince = new Map(); // role -> epoch ms it reported CONNECTING
        this._lastResult = null;
    }

    // ── public API ─────────────────────────────────────────────────────────

    /** The initial ownership this process should take at boot. */
    async initialClaim() {
        let nodes = [];
        let assignments = [];
        try {
            [nodes, assignments] = await Promise.all([
                this.store.listNodes(),
                this.store.listAssignments(),
            ]);
        } catch (err) {
            // The store is unreachable. Do NOT invent a local-only ownership:
            // the caller's fail-open path (the primary role serves every shard,
            // everyone else stands by) is the safe outcome, and the absence of
            // a shared lease is logged loudly.
            this._reportedState = 'CONNECTING';
            return { shardIds: [], reason: 'coordinator_error', error: err.message };
        }

        const livePeers = nodes.filter(n => n.role !== this.role && n.ageMs != null && n.ageMs <= this.config.staleAfterMs);
        const now = this.now();

        let plan;
        let reason;
        if (!livePeers.length) {
            // Simultaneous boot (or a single-node fleet): every process computes
            // the same deterministic split and claims only its own share. The
            // atomic claim makes a duplicate impossible even if two processes
            // race; the monitor converges anything that lands unevenly.
            plan = planAssignment({ shardCount: this.config.shardCount, nodes: this.config.nodes, strategy: this.config.strategy });
            reason = this.config.nodes.length === 1 ? 'single_node' : 'bootstrap';
        } else {
            plan = planShards({
                shardCount: this.config.shardCount,
                nodes: this._plannerNodes(nodes, {}, now, true),
                current: assignments,
                options: {
                    maxMovesPerRound: 0,
                    threshold: 0,
                    maxPerNode: this.options.maxPerNode,
                    capacity: CAPACITY_DEFAULTS,
                },
            }).target;
            reason = 'dynamic';
        }

        const desired = reason === 'dynamic'
            ? [...(plan[this.role] || [])]
            : shardsFor(plan.plan, this.role);

        const claimed = [];
        for (const shardId of desired) {
            try {
                const res = await this.coordinator.claimWithEpoch(shardId, null);
                if (res.ok) {
                    claimed.push(shardId);
                    this.applier?.setEpoch?.(shardId, res.epoch);
                }
            } catch (_) { /* one bad shard must not block boot */ }
        }

        // Release rows this role still holds that the plan no longer gives it.
        const stale = assignments
            .filter(a => a.ownerRole === this.role && !claimed.includes(a.shardId))
            .map(a => a.shardId);
        if (stale.length) {
            const epochs = {};
            for (const a of assignments) if (stale.includes(a.shardId)) epochs[a.shardId] = a.epoch;
            await this.coordinator.releaseShards(stale, epochs).catch(() => {});
        }

        this._reportedState = claimed.length ? 'CONNECTING' : 'ONLINE';
        return {
            shardIds: claimed.sort((a, b) => a - b),
            reason,
            plan: reason === 'dynamic' ? plan : plan.plan,
        };
    }

    /** One monitor tick. Serialised; never throws. */
    async tick() {
        if (this._ticking) return { skipped: 'in_flight' };
        this._ticking = true;
        try {
            this._lastResult = await this._tick();
            return this._lastResult;
        } catch (err) {
            this.logger.error('tick_failed', { cluster: this.role, error: err.message });
            return { error: err.message };
        } finally {
            this._ticking = false;
        }
    }

    /** What this process should tell its heartbeat/status row. */
    get reportedState() {
        return this._reportedState;
    }

    // ── tick internals ─────────────────────────────────────────────────────

    async _tick() {
        const now = this.now();
        const [nodes, assignments, transfers, clusterStates] = await Promise.all([
            this.store.listNodes(),
            this.store.listAssignments(),
            this.store.listTransfers(),
            this.store.listClusterStates(),
        ]);

        const health = this._classify(nodes, clusterStates, now);
        await this._publishSelf(now, nodes, clusterStates);

        // 1. Renew our leases with fencing. Anything we lost is dropped from the
        //    gateway immediately — this is the stale-owner guard.
        const lost = await this._renewFenced(now);
        if (lost.length) await this._dropLostShards(lost, now);

        // 2. Drive in-flight handoffs (source releases, target claims).
        const activeTransfers = await this._handleTransfers(transfers, assignments, health, now);

        // 3. Plan.
        const plan = planShards({
            shardCount: this.config.shardCount,
            nodes: this._plannerNodes(nodes, health, now, false),
            current: assignments,
            options: {
                maxMovesPerRound: this.options.maxMovesPerRound,
                threshold: this.options.threshold,
                maxPerNode: this.options.maxPerNode,
                capacity: CAPACITY_DEFAULTS,
            },
        });

        this._reportCapacity(plan, now);
        if (plan.reason === 'balanced' || !plan.moves.length) {
            return { plan, moves: [], activeTransfers: [...activeTransfers.keys()], reason: plan.reason };
        }

        // 4. A dead cluster's shards are reclaimed as ONE batch (a single
        //    gateway reshard, paced by discord.js's identify throttler) instead
        //    of one per cooldown window — absorbing a whole dead node must not
        //    take minutes. Balance moves stay rolling (one per window).
        const failover = await this._reclaimFailover(plan, transfers, health, now);
        if (failover.length) {
            return { plan, moves: failover, activeTransfers: [...activeTransfers.keys()], reason: 'failover' };
        }

        // 5. Otherwise start at most one balance move per cooldown window.
        const started = await this._initiateMove(plan, activeTransfers, health, now);
        return {
            plan,
            moves: started ? [started] : [],
            activeTransfers: [...activeTransfers.keys()],
            reason: plan.reason,
        };
    }

    /**
     * Reclaim every shard a confirmed-dead cluster owned, in one batch.
     *
     * Only the node the planner picks as the destination acts, and it claims
     * all of its incoming shards before doing ONE `applier.apply(...)`, so a
     * dead node with four shards costs one reconnect, not four.
     *
     * @returns {Promise<Array<object>>} the moves this node started
     */
    async _reclaimFailover(plan, transfers, health, now) {
        if (!this.applier?.apply) return [];
        const owned = new Set(this.applier.getState ? this.applier.getState().shardIds : []);
        const cap = Math.max(1, Number(this.options.failoverMaxMoves) || 1);
        const moves = (plan.allMoves || plan.moves || [])
            .filter(m => (m.kind === 'failover' || m.kind === 'assign') && m.to === this.role)
            .filter(m => !owned.has(m.shardId))
            .filter(m => !(this._failedShards.get(m.shardId) > now))
            .slice(0, cap);
        if (!moves.length) return [];

        const transferByShard = new Map((transfers || []).map(t => [t.shardId, t]));
        const claimed = [];
        const started = [];

        for (const move of moves) {
            const existing = transferByShard.get(move.shardId);
            // The source is alive and still releasing: wait for it.
            if (existing && existing.phase === TRANSFER_PHASES.PENDING_SOURCE_RELEASE) {
                const src = move.from && health[move.from];
                if (src && src.eligible) continue;
            }
            const epoch = existing && existing.epoch != null
                ? existing.epoch
                : Math.max(1, Number(move.epoch) + 1);

            if (!existing) {
                const lockKey = 'shard_rebalance';
                const operationId = `move:${move.kind}:${move.from || 'none'}>${move.to}:${move.shardId}:${epoch}`;
                const got = await this.coordinator.acquireLock(lockKey, { operationId, ttlMs: this.options.lockTtlMs });
                if (!got) break;
                try {
                    await this.coordinator.beginTransfer({
                        shardId: move.shardId,
                        fromRole: move.from,
                        toRole: move.to,
                        epoch,
                        reason: move.kind,
                    });
                    this._lastMoveAt = now;
                    this._lastMoveByShard.set(move.shardId, now);
                    this.logger.event('failover_started', {
                        op: operationId, cluster: this.role, shard: move.shardId, epoch,
                        from: move.from || '-', to: move.to,
                    });
                    await this._record(operationId, 'failover_started', {
                        cluster: move.to, shardId: move.shardId, epoch,
                        detail: { from: move.from, to: move.to, reason: move.kind },
                    });
                    started.push(move);
                } finally {
                    await this.coordinator.releaseLock(lockKey).catch(() => {});
                }
            }

            const res = await this.coordinator.claimWithEpoch(move.shardId, epoch);
            if (!res.ok) continue;
            this.applier?.setEpoch?.(move.shardId, res.epoch);
            claimed.push({ shardId: move.shardId, epoch: res.epoch });
            await this.store.setTransferPhase(move.shardId, TRANSFER_PHASES.PENDING_TARGET_READY).catch(() => {});
        }

        if (!claimed.length) return started;

        this._setBusy(true);
        try {
            const state = this.applier.getState ? this.applier.getState() : { shardIds: [] };
            const next = [...new Set([...state.shardIds, ...claimed.map(c => c.shardId)])].sort((a, b) => a - b);
            const applied = await this.applier.apply(next, {
                reason: 'failover',
                shardIds: claimed.map(c => c.shardId),
            });
            if (applied && applied.ok) {
                for (const c of claimed) {
                    this._applyAttempts.delete(c.shardId);
                    await this.store.setTransferPhase(c.shardId, TRANSFER_PHASES.DONE).catch(() => {});
                    await this.store.deleteTransfer(c.shardId).catch(() => {});
                    this.logger.event('new_shard_owner_ready', {
                        op: `transfer:${c.shardId}`, cluster: this.role, shard: c.shardId, epoch: c.epoch,
                    });
                    await this._record(`ready:${c.shardId}:${c.epoch}`, 'new_shard_owner_ready', {
                        cluster: this.role, shardId: c.shardId, epoch: c.epoch,
                    });
                }
            } else {
                for (const c of claimed) {
                    const attempts = (this._applyAttempts.get(c.shardId) || 0) + 1;
                    this._applyAttempts.set(c.shardId, attempts);
                    if (attempts >= this.options.maxApplyAttempts) {
                        this._failedShards.set(c.shardId, now + this.options.shardCooldownMs);
                        this._applyAttempts.delete(c.shardId);
                    }
                    await this.coordinator.releaseShards([c.shardId], { [c.shardId]: c.epoch }).catch(() => {});
                    this.applier?.removeEpoch?.(c.shardId);
                }
            }
        } finally {
            this._setBusy(false);
        }

        return started.length
            ? started
            : claimed.map(c => ({ kind: 'failover', to: this.role, shardId: c.shardId, epoch: c.epoch }));
    }

    _classify(nodes, clusterStates, now) {
        const nodeByRole = new Map(nodes.map(n => [n.role, n]));
        const stateByRole = new Map(clusterStates.map(s => [s.role, s]));
        const health = {};
        for (const role of this.config.nodes) {
            const isSelf = role === this.role;
            const node = nodeByRole.get(role);
            const reported = stateByRole.get(role) || {};
            const obs = {
                ageMs: isSelf ? 0 : (node ? node.ageMs : null),
                heartbeatIntervalMs: (node && node.heartbeatIntervalMs) || this.config.heartbeatMs,
                reportedState: isSelf ? this._reportedState : reported.state,
                shardReady: node && node.shardReady,
                shardTotal: node && node.shardTotal,
                cpuPercent: node && node.cpuPercent != null ? node.cpuPercent : reported.cpuPercent,
                ramMB: node && node.ramMB != null ? node.ramMB : reported.ramMB,
                ramTotalMB: node && node.ramTotalMB != null ? node.ramTotalMB : reported.ramTotalMB,
                staleAfterMs: this.config.staleAfterMs,
                now,
            };
            const result = this.health.observe(role, obs);
            health[role] = result;
            if (result.transition) this._onTransition(role, result, now);
        }
        return health;
    }

    _onTransition(role, result, now) {
        const from = result.previous || 'UNKNOWN';
        const to = result.state;
        const base = { cluster: role, from, to };

        if (to === 'OFFLINE' && result.offlineConfirmed) {
            this.logger.warn('cluster_confirmed_offline', { ...base, misses: result.misses });
            this._record(`offline:${role}:${now}`, 'cluster_confirmed_offline', { cluster: role, detail: { from, to } });
            this.store.upsertClusterState({
                role,
                state: 'OFFLINE',
                failureCount: 1,
                lastFailureAt: new Date(now).toISOString(),
            }).catch(() => {});
        } else if (to === 'OFFLINE' && result.classification && result.classification.neverReported) {
            // Never reported at all: not a confirmed failure, just no data.
            this.logger.event('cluster_unreachable', { ...base, reason: 'never_reported' });
        } else if (to === 'RECOVERING') {
            this.logger.event('cluster_recovered', base);
            this._record(`recovered:${role}:${now}`, 'cluster_recovered', { cluster: role, detail: { from, to } });
        } else if (to === 'ONLINE' && from === 'RECOVERING') {
            this.logger.event('cluster_stable', base);
            this._record(`stable:${role}:${now}`, 'cluster_stable', { cluster: role, detail: { from, to } });
        } else if (from === 'UNKNOWN' && (to === 'ONLINE' || to === 'DEGRADED')) {
            this.logger.event('cluster_registered', { ...base, node: this.nodeName });
        }
    }

    async _publishSelf(now, nodes, clusterStates) {
        const selfNode = nodes.find(n => n.role === this.role) || {};
        const previous = clusterStates.find(s => s.role === this.role) || {};
        const state = this.applier?.getState ? this.applier.getState() : { shardIds: [], ready: 0, total: 0, connected: false };
        // Keep the reported state honest between operations: a node with a
        // connected gateway and every shard ready is ONLINE, not "connecting"
        // forever (the state used to be set only inside an operation).
        if (!this._busy) {
            this._reportedState = state.connected
                ? (state.ready >= state.total ? 'ONLINE' : 'DEGRADED')
                : 'CONNECTING';
        }
        const score = loadScore({
            cpuPercent: selfNode.cpuPercent,
            ramMB: selfNode.ramMB,
            ramTotalMB: selfNode.ramTotalMB,
            guildCount: selfNode.guildCount,
        }, { fleet: nodes });
        const clusterState = this._reportedState === 'REBALANCING'
            ? 'REBALANCING'
            : (state.connected ? (state.ready >= state.total ? 'ONLINE' : 'DEGRADED') : 'CONNECTING');
        try {
            await this.store.upsertClusterState({
                role: this.role,
                nodeName: this.nodeName || selfNode.nodeName || this.role,
                state: clusterState,
                gatewayStatus: state.connected ? 'connected' : 'idle',
                shardIds: state.shardIds,
                shardReady: state.ready,
                shardTotal: state.total,
                guildCount: selfNode.guildCount,
                cpuPercent: selfNode.cpuPercent,
                ramMB: selfNode.ramMB,
                ramTotalMB: selfNode.ramTotalMB,
                loadScore: score,
                failureCount: previous.failureCount || 0,
                lastFailureAt: previous.lastFailureAt || null,
                recoveredAt: previous.recoveredAt || null,
                ownershipEpoch: this.applier?.getEpochs ? Math.max(0, ...Object.values(this.applier.getEpochs())) : null,
            });
        } catch (err) {
            this.logger.warn('state_publish_failed', { cluster: this.role, error: err.message });
        }
    }

    _plannerNodes(nodes, health, now, booting) {
        const nodeByRole = new Map(nodes.map(n => [n.role, n]));
        const boot = now - this.startedAt < this.options.bootGraceMs;
        return this.config.nodes.map(role => {
            const node = nodeByRole.get(role) || {};
            const h = health[role] || { eligible: true, state: 'ONLINE', classification: {} };
            // A role that has never heartbeated is assumed to be starting up for
            // the boot grace window, so three simultaneous boots converge on the
            // same plan instead of fighting over the first shards.
            const assumedStarting = (h.classification && h.classification.neverReported) && (booting || boot);
            // A brief gateway reconnect is not a failure: keep the cluster
            // eligible through a grace window so a normal reconnect never
            // triggers a mass reassignment.
            let connectingGrace = false;
            if (h.state === 'CONNECTING') {
                if (!this._connectingSince.has(role)) this._connectingSince.set(role, now);
                connectingGrace = now - this._connectingSince.get(role) < this.options.connectingGraceMs;
            } else {
                this._connectingSince.delete(role);
            }
            return {
                role,
                eligible: role === this.role ? true : (h.eligible || assumedStarting || connectingGrace),
                state: role === this.role ? this._reportedState : h.state,
                cpuPercent: node.cpuPercent,
                ramMB: node.ramMB,
                ramTotalMB: node.ramTotalMB,
                guildCount: node.guildCount,
                failureCount: 0,
            };
        });
    }

    _reportCapacity(plan, now) {
        if (!plan.capacityExhausted) {
            this._capacityExhausted = false;
            return;
        }
        if (this._capacityExhausted) return; // log once per episode
        this._capacityExhausted = true;
        this._lastCapacityLog = now;
        this.logger.warn('capacity_limit_reached', {
            cluster: this.role,
            unassigned: plan.unassigned.join(',') || '-',
            shards: this.config.shardCount,
            reason: plan.reason,
        });
        this._record(`capacity:${now}`, 'capacity_limit_reached', {
            cluster: this.role,
            detail: { unassigned: plan.unassigned, reason: plan.reason },
        });
    }

    async _initiateMove(plan, activeTransfers, health, now) {
        if (now - this._lastMoveAt < this.options.rebalanceCooldownMs) return null;

        const move = plan.moves.find(m => {
            if (activeTransfers.has(m.shardId)) return false;
            const retryAfter = this._failedShards.get(m.shardId);
            if (retryAfter && now < retryAfter) return false;
            const last = this._lastMoveByShard.get(m.shardId) || 0;
            return now - last >= this.options.shardCooldownMs;
        });
        if (!move) return null;

        const lockKey = 'shard_rebalance';
        const operationId = `move:${move.kind}:${move.from || 'none'}>${move.to}:${move.shardId}:${move.epoch + 1}`;
        const got = await this.coordinator.acquireLock(lockKey, { operationId, ttlMs: this.options.lockTtlMs });
        if (!got) return null;

        try {
            const epoch = Math.max(1, Number(move.epoch) + 1);
            await this.coordinator.beginTransfer({
                shardId: move.shardId,
                fromRole: move.from,
                toRole: move.to,
                epoch,
                reason: move.kind,
            });
            this._lastMoveAt = now;
            this._lastMoveByShard.set(move.shardId, now);
            this.logger.event(move.kind === 'failover' ? 'failover_started' : 'rebalancing_started', {
                op: operationId,
                cluster: this.role,
                shard: move.shardId,
                epoch,
                from: move.from || '-',
                to: move.to,
            });
            await this._record(operationId, move.kind === 'failover' ? 'failover_started' : 'rebalancing_started', {
                cluster: move.to,
                shardId: move.shardId,
                epoch,
                detail: { from: move.from, to: move.to, reason: move.kind },
            });

            // Act immediately on the half of the handoff this process owns.
            const transfer = { shardId: move.shardId, fromRole: move.from, toRole: move.to, epoch, phase: TRANSFER_PHASES.PENDING_SOURCE_RELEASE };
            if (move.from === this.role) {
                await this._sourceRelease(transfer, now);
            } else if (move.to === this.role) {
                const sourceLive = move.from && health[move.from] && health[move.from].eligible;
                if (!sourceLive) await this._targetClaim(transfer, now);
            }
            return move;
        } finally {
            await this.coordinator.releaseLock(lockKey).catch(() => {});
        }
    }

    async _handleTransfers(transfers, assignments, health, now) {
        const active = new Set();
        const assignmentByShard = new Map(assignments.map(a => [a.shardId, a]));

        for (const transfer of transfers) {
            const row = assignmentByShard.get(transfer.shardId);
            const age = transfer.ageMs == null ? 0 : transfer.ageMs;

            // Timed-out handoff: escalate (if the source's lease has lapsed so
            // the target can safely claim) or abandon it so the planner can
            // place the shard somewhere else. Never retried in a tight loop:
            // the per-shard cooldown applies to the next attempt.
            if (age > this.options.transferTimeoutMs) {
                const leaseLapsed = !row || row.ageMs == null || row.ageMs > this.config.staleAfterMs;
                if (transfer.phase === TRANSFER_PHASES.PENDING_SOURCE_RELEASE
                    && transfer.fromRole
                    && leaseLapsed) {
                    this.logger.warn('transfer_escalated', { cluster: this.role, shard: transfer.shardId, op: `transfer:${transfer.shardId}` });
                    await this.store.setTransferPhase(transfer.shardId, TRANSFER_PHASES.PENDING_TARGET_READY);
                    transfer.phase = TRANSFER_PHASES.PENDING_TARGET_READY;
                } else {
                    this.logger.warn('transfer_abandoned', { cluster: this.role, shard: transfer.shardId, op: `transfer:${transfer.shardId}` });
                    await this.store.deleteTransfer(transfer.shardId);
                    continue;
                }
            }

            // Source side: stop serving, then release the row.
            if (transfer.fromRole === this.role && transfer.phase === TRANSFER_PHASES.PENDING_SOURCE_RELEASE) {
                const stillMine = !row || row.ownerRole === this.role;
                if (stillMine) {
                    await this._sourceRelease(transfer, now);
                } else {
                    await this.store.setTransferPhase(transfer.shardId, TRANSFER_PHASES.PENDING_TARGET_READY);
                }
                active.add(transfer.shardId);
                continue;
            }

            // Target side: claim once the source has actually released.
            if (transfer.toRole === this.role) {
                if (transfer.phase === TRANSFER_PHASES.DONE) {
                    await this.store.deleteTransfer(transfer.shardId);
                    continue;
                }
                const sourceStillLive = row
                    && row.ownerRole !== this.role
                    && (row.ageMs == null || row.ageMs <= this.config.staleAfterMs)
                    && health[row.ownerRole] && health[row.ownerRole].eligible;
                if (transfer.phase === TRANSFER_PHASES.PENDING_SOURCE_RELEASE && sourceStillLive) {
                    active.add(transfer.shardId);
                    continue;
                }
                await this._targetClaim(transfer, now);
                active.add(transfer.shardId);
                continue;
            }

            active.add(transfer.shardId);
        }
        return active;
    }

    async _sourceRelease(transfer, now) {
        const { shardId } = transfer;
        const epochs = this.applier?.getEpochs ? this.applier.getEpochs() : {};
        const epoch = epochs[shardId] != null ? epochs[shardId] : Math.max(0, transfer.epoch - 1);
        this._setBusy(true);
        try {
            if (this.applier?.getState) {
                const state = this.applier.getState();
                if (state.shardIds.includes(shardId)) {
                    const next = state.shardIds.filter(id => id !== shardId);
                    await this.applier.apply(next, { reason: 'release', shardId, epoch });
                }
            }
            // Disconnect first, release second: the target may claim the instant
            // the row disappears, and there must be no overlap.
            await this.coordinator.releaseShards([shardId], { [shardId]: epoch });
            this.applier?.removeEpoch?.(shardId);
            await this.store.setTransferPhase(shardId, TRANSFER_PHASES.PENDING_TARGET_READY);
            this.logger.event('shard_ownership_released', {
                op: `transfer:${shardId}`, cluster: this.role, shard: shardId, epoch,
            });
            await this._record(`release:${shardId}:${epoch}`, 'shard_ownership_released', {
                cluster: this.role, shardId, epoch,
            });
        } finally {
            this._setBusy(false);
        }
    }

    async _targetClaim(transfer, now) {
        const { shardId } = transfer;
        this._setBusy(true);
        try {
            const res = await this.coordinator.claimWithEpoch(shardId, transfer.epoch);
            if (!res.ok) {
                // The source still holds a live lease; wait for the next tick.
                return false;
            }
            this.applier?.setEpoch?.(shardId, res.epoch);
            let applied = { ok: true, ready: 0, total: 0, shardIds: [] };
            if (this.applier?.apply) {
                const state = this.applier.getState();
                const next = [...new Set([...state.shardIds, shardId])].sort((a, b) => a - b);
                applied = await this.applier.apply(next, { reason: 'claim', shardId, epoch: res.epoch });
            }
            if (!applied.ok) {
                // Could not bring the shard up: give it back so the planner can
                // place it somewhere that can, instead of holding it dark.
                const attempts = (this._applyAttempts.get(shardId) || 0) + 1;
                this._applyAttempts.set(shardId, attempts);
                if (attempts >= this.options.maxApplyAttempts) {
                    this._failedShards.set(shardId, now + this.options.shardCooldownMs);
                    this._applyAttempts.delete(shardId);
                    this.logger.warn('shard_apply_failed', { cluster: this.role, shard: shardId, attempts });
                }
                await this.coordinator.releaseShards([shardId], { [shardId]: res.epoch }).catch(() => {});
                this.applier?.removeEpoch?.(shardId);
                return false;
            }
            this._applyAttempts.delete(shardId);
            await this.store.setTransferPhase(shardId, TRANSFER_PHASES.DONE);
            await this.store.deleteTransfer(shardId);
            this.logger.event('new_shard_owner_ready', {
                op: `transfer:${shardId}`, cluster: this.role, shard: shardId, epoch: res.epoch,
            });
            await this._record(`ready:${shardId}:${res.epoch}`, 'new_shard_owner_ready', {
                cluster: this.role, shardId, epoch: res.epoch,
            });
            return true;
        } finally {
            this._setBusy(false);
        }
    }

    async _renewFenced(now) {
        const epochs = this.applier?.getEpochs ? this.applier.getEpochs() : {};
        const owned = Object.keys(epochs).map(Number).filter(Number.isInteger);
        if (!owned.length) {
            this._renewFailingSince = null;
            return [];
        }
        try {
            const res = await this.store.renewWithEpoch(owned, { role: this.role, epochs });
            this._renewFailingSince = null;
            if (res.lost && res.lost.length) {
                for (const shardId of res.lost) {
                    this.logger.warn('ownership_lease_expired', {
                        op: `renew:${shardId}`, cluster: this.role, shard: shardId, epoch: epochs[shardId],
                    });
                    await this._record(`lease-expired:${shardId}:${now}`, 'ownership_lease_expired', {
                        cluster: this.role, shardId, epoch: epochs[shardId],
                    });
                }
            }
            return res.lost || [];
        } catch (err) {
            if (this._renewFailingSince == null) this._renewFailingSince = now;
            const failingForMs = now - this._renewFailingSince;
            this.logger.warn('renew_failed', { cluster: this.role, error: err.message, failingForMs });
            // A transient blip is tolerated. A sustained inability to reach the
            // store means ownership can no longer be proven: stop serving so a
            // survivor that claims the lapsed lease can never overlap with us.
            if (this.options.renewFenceGraceMs > 0 && failingForMs >= this.options.renewFenceGraceMs) {
                this.logger.warn('ownership_unverifiable_self_fence', {
                    cluster: this.role, shards: owned.join(','), failingForMs,
                });
                await this._record(`self-fence:${now}`, 'ownership_unverifiable_self_fence', {
                    cluster: this.role, detail: { shards: owned, failingForMs },
                });
                // Do not re-fence on every tick while still partitioned.
                this._renewFailingSince = now;
                return [...owned];
            }
            return [];
        }
    }

    async _dropLostShards(lost, now) {
        if (!this.applier?.getState) return;
        const state = this.applier.getState();
        const next = state.shardIds.filter(id => !lost.includes(id));
        if (next.length === state.shardIds.length) {
            for (const shardId of lost) this.applier?.removeEpoch?.(shardId);
            return;
        }
        this._setBusy(true);
        try {
            await this.applier.apply(next, { reason: 'fencing', shardIds: lost });
            for (const shardId of lost) this.applier?.removeEpoch?.(shardId);
            this.logger.warn('stale_ownership_dropped', { cluster: this.role, shards: lost.join(',') });
        } finally {
            this._setBusy(false);
        }
    }

    _setBusy(busy) {
        this._busy = Boolean(busy);
        if (this._busy) this._reportedState = 'REBALANCING';
        else if (this._reportedState === 'REBALANCING') this._reportedState = 'ONLINE';
    }

    async _record(operationId, event, { cluster = null, shardId = null, epoch = null, detail = null } = {}) {
        try {
            await this.store.recordOperation({ operationId, event, cluster, shardId, epoch, detail });
        } catch (_) { /* logging never blocks an operation */ }
    }
}

module.exports = { ShardRebalancer, TRANSFER_PHASES, REBALANCER_DEFAULTS: DEFAULTS };
