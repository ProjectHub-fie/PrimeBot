/**
 * Shard runtime — the glue between the allocator and this bot process.
 *
 * Responsibilities:
 *  - resolve the shard config + this node's identity,
 *  - decide the initial shard set BEFORE login,
 *  - expose the gateway adapter the rebalancer drives (apply a new shard set),
 *  - publish shard/guild/CPU/RAM telemetry for the heartbeat,
 *  - run one monitor tick per heartbeat (no extra timer, no duplicate
 *    scheduler) that renews leases with fencing and advances allocation.
 *
 * Modes:
 *  - `static`  : the previous deterministic split (rollback switch).
 *  - `dynamic` : the legacy claim-based coordinator (kept for compatibility).
 *  - `auto`    : the capacity-aware dynamic allocator (default).
 *
 * Everything is inert unless SHARD_COUNT is set, so a single-process
 * deployment behaves exactly as before.
 */

const os = require('os');
const { resolveShardConfig } = require('./config');
const { resolveNodeIdentity } = require('../nodeIdentity');
const { ShardCoordinator, MemoryShardStore } = require('./coordinator');
const { planAssignment, shardsFor } = require('./assignment');
const { ShardRebalancer } = require('./rebalancer');
const { createShardLogger } = require('./log');

const STARTED_AT = new Date();

function toInt(value, fallback) {
    const n = Number.parseInt(value, 10);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function sameSet(a, b) {
    if (a.length !== b.length) return false;
    const sortedA = [...a].sort((x, y) => x - y);
    const sortedB = [...b].sort((x, y) => x - y);
    return sortedA.every((v, i) => v === sortedB[i]);
}

function createShardRuntime({
    env = process.env,
    logger = console,
    store = null,
    client = null,
    clock = () => Date.now(),
} = {}) {
    const identity = resolveNodeIdentity(env);
    const config = resolveShardConfig(env, { role: identity.role });
    const enabled = config.enabled;
    const structured = createShardLogger(logger);
    // `NODE_ROLE` is authoritative when set. When it is not, every host falls
    // back to sn1 — and three hosts that all think they are sn1 can only ever
    // have ONE of them online (they all plan the same shards). So a node
    // without an explicit role negotiates a free one instead.
    const explicitRole = String(env.NODE_ROLE || '').trim().length > 0;
    let roleCollisionWarned = false;

    let shardStore = store;
    // Static mode never touches the shard table: the plan is a pure function of
    // the environment, so every host agrees without a database round-trip.
    if (enabled && !config.isStatic && !shardStore) {
        // Loaded lazily so a deployment without SHARD_COUNT never touches the
        // shard tables (or the season pool) at all.
        const { PostgresShardStore } = require('./store');
        shardStore = new PostgresShardStore();
    }

    const coordinator = enabled && !config.isStatic
        ? new ShardCoordinator({ store: shardStore, role: identity.role, nodeName: identity.nodeName, config, logger })
        : null;

    let currentShards = [];
    let epochs = {};
    let decided = false;
    let lastCpu = process.cpuUsage();
    let lastCpuAt = Date.now();
    let loop = null;
    let shardLost = false;
    let hooks = {};
    let lastTickAt = 0;
    let lastTickResult = null;
    let ticking = false;
    let handoffTimer = null;

    /**
     * One bounded fast re-check while a shard handoff is in flight. This is
     * NOT a scheduler: it is armed only when a transfer exists and disarms as
     * soon as none does, so a steady fleet never runs it.
     */
    function scheduleHandoffFollowUp() {
        if (handoffTimer) return;
        const delay = Math.max(1000, toInt(env.SHARD_HANDOFF_TICK_MS, 3000));
        handoffTimer = setTimeout(() => {
            handoffTimer = null;
            tick().catch(() => {});
        }, delay);
        if (handoffTimer.unref) handoffTimer.unref();
    }

    const applier = {
        getState() {
            const live = hooks.getClientState ? hooks.getClientState() : null;
            if (live) {
                return {
                    shardIds: [...currentShards],
                    ready: Number(live.ready) || 0,
                    total: Number(live.total) || currentShards.length,
                    connected: Boolean(live.connected),
                };
            }
            return {
                shardIds: [...currentShards],
                ready: currentShards.length,
                total: currentShards.length,
                connected: false,
            };
        },
        async apply(shardIds, meta) {
            const next = [...new Set((shardIds || []).map(Number).filter(Number.isInteger))].sort((a, b) => a - b);
            const previous = [...currentShards];
            if (sameSet(next, previous) && !(meta && meta.force)) {
                const state = this.getState();
                return {
                    ok: state.connected ? state.ready >= state.total : next.length === 0,
                    ready: state.ready,
                    total: state.total,
                    shardIds: next,
                    applied: false,
                };
            }
            if (!hooks.applyShards) {
                // No gateway adapter (tests, or a report-only deployment):
                // record the intent so the allocator state stays coherent.
                currentShards = next;
                return { ok: true, ready: next.length, total: next.length, shardIds: next, applied: false };
            }
            let result;
            try {
                result = await hooks.applyShards(next, meta || {});
            } catch (err) {
                structured.error('reshard_failed', { cluster: identity.role, shards: next.join(',') || 'none', error: err.message });
                // Restore the previous set so the process keeps serving what it
                // had instead of believing in a shard set it never applied.
                currentShards = previous;
                return { ok: false, ready: 0, total: previous.length, shardIds: previous, error: err.message };
            }
            currentShards = next;
            const ok = result && result.ok !== false;
            return {
                ok,
                ready: result && result.ready != null ? Number(result.ready) : (ok ? next.length : 0),
                total: result && result.total != null ? Number(result.total) : next.length,
                shardIds: next,
                applied: true,
            };
        },
        getEpochs() { return { ...epochs }; },
        setEpoch(shardId, epoch) {
            const id = Number(shardId);
            const value = Number(epoch);
            if (Number.isInteger(id) && Number.isFinite(value)) epochs[id] = value;
        },
        removeEpoch(shardId) { delete epochs[Number(shardId)]; },
        get shardIds() { return [...currentShards]; },
    };

    const rebalancer = enabled && config.mode === 'auto'
        ? new ShardRebalancer({
            store: shardStore,
            coordinator,
            config,
            role: identity.role,
            nodeName: identity.nodeName,
            applier,
            logger: structured,
            now: clock,
            options: {
                maxPerNode: config.maxPerNodeExplicit,
                maxMovesPerRound: toInt(env.SHARD_REBALANCE_MAX_MOVES, 1),
                rebalanceCooldownMs: toInt(env.SHARD_REBALANCE_COOLDOWN_MS, 60000),
                shardCooldownMs: toInt(env.SHARD_SHARD_COOLDOWN_MS, 300000),
                transferTimeoutMs: toInt(env.SHARD_TRANSFER_TIMEOUT_MS, 300000),
                bootGraceMs: toInt(env.SHARD_BOOT_GRACE_MS, 120000),
                connectingGraceMs: toInt(env.SHARD_CONNECTING_GRACE_MS, 60000),
            },
        })
        : null;

    function cpuPercent() {
        try {
            const now = Date.now();
            const usage = process.cpuUsage(lastCpu);
            const elapsedMs = Math.max(1, now - lastCpuAt);
            lastCpu = process.cpuUsage();
            lastCpuAt = now;
            const pct = ((usage.user + usage.system) / 1000) / elapsedMs * 100;
            return Math.max(0, Math.min(999, Math.round(pct * 10) / 10));
        } catch (_) {
            return null;
        }
    }

    function memoryMB() {
        try {
            return Math.round(process.memoryUsage().rss / 1024 / 1024);
        } catch (_) {
            return null;
        }
    }

    function shardState(target = client) {
        const collection = target && target.shards ? target.shards : null;
        if (!collection || typeof collection[Symbol.iterator] !== 'function') {
            return { shardIds: [...currentShards], shardReady: 0, shardTotal: currentShards.length, connected: false };
        }
        const ids = [];
        let ready = 0;
        for (const shard of collection.values()) {
            ids.push(Number(shard.id));
            if (shard.status === 'ready') ready++;
        }
        const connected = Boolean(target && target.ws && !target.ws.destroyed);
        return {
            shardIds: ids.length ? ids.sort((a, b) => a - b) : [...currentShards],
            shardReady: ready,
            shardTotal: ids.length || currentShards.length,
            connected,
        };
    }

    /** Telemetry merged into the heartbeat row. */
    function telemetry(target = client) {
        if (!enabled) return null;
        const state = shardState(target);
        return {
            shardIds: state.shardIds,
            shardReady: state.shardReady,
            shardTotal: state.shardTotal,
            startedAt: STARTED_AT,
            cpuPercent: cpuPercent(),
            ramMB: memoryMB(),
            ramTotalMB: Math.round(os.totalmem() / 1024 / 1024),
            pid: process.pid,
            version: process.env.npm_package_version || null,
            clusterState: rebalancer ? rebalancer.reportedState : null,
        };
    }

    /**
     * Pick a role that no other live process is reporting.
     * Only runs when `NODE_ROLE` is unset.
     */
    async function negotiateRole() {
        if (!enabled) return identity.role;
        // Static mode: NODE_ROLE is the assignment, never negotiated.
        if (config.isStatic) {
            if (!explicitRole) {
                logger.warn(
                    '[SHARD] SHARD_MODE=static without NODE_ROLE — every host plans sn1\'s shards and they will fight over shard 0. '
                    + 'Set NODE_ROLE=sn1/sn2/sn3 on each host (or SHARD_MODE=auto).',
                );
            }
            return identity.role;
        }
        if (explicitRole) {
            if (!roleCollisionWarned) {
                const peer = await coordinator.roleTakenByPeer().catch(() => null);
                if (peer) {
                    roleCollisionWarned = true;
                    logger.warn(`[SHARD] NODE_ROLE=${identity.role} is already served by another node (pid ${peer.pid}) — this host cannot serve. Give every host its own NODE_ROLE (sn1/sn2/sn3) or unset NODE_ROLE so it is negotiated.`);
                }
            }
            return identity.role;
        }
        try {
            const taken = await coordinator.roleTakenByPeer();
            if (!taken) return identity.role;
            const live = await shardStore.listNodes();
            const fresh = live.filter(n => n.ageMs != null && n.ageMs <= config.staleAfterMs);
            const free = config.nodes.find(role => !fresh.some(n => n.role === role));
            if (!free) return identity.role; // every role is live — stand by
            const previous = identity.role;
            identity.role = free;
            coordinator.setRole(free);
            if (rebalancer) rebalancer.role = free;
            // Every other identity consumer (monitor pulse, status views)
            // resolves from the environment, so keep it in sync.
            env.NODE_ROLE = free;
            if (env === process.env) process.env.NODE_ROLE = free;
            logger.log(`[SHARD] role ${previous} is already served by another node (pid ${taken.pid}) — adopting ${free}`);
            return free;
        } catch (err) {
            logger.warn('[SHARD] role negotiation failed:', err.message);
            return identity.role;
        }
    }

    /** Claim this node's shards. Never throws — a coordinator outage must not stop boot. */
    async function claim() {
        if (!enabled) return { shardIds: [], reason: 'disabled' };
        if (config.isStatic) {
            const plan = planAssignment({ shardCount: config.shardCount, nodes: config.nodes, strategy: config.strategy });
            currentShards = shardsFor(plan.plan, identity.role);
            const label = currentShards.length ? currentShards.join(',') : 'none';
            if (currentShards.length) {
                logger.log(`[SHARD] ${identity.role} serves shards ${label} (static plan, ${config.shardCount} total)`);
            } else {
                logger.warn(`[SHARD] ${identity.role} has no shards in the static plan (SHARD_NODES=${config.nodes.join(',')}, SHARD_COUNT=${config.shardCount}) — standing by.`);
            }
            decided = true;
            return { shardIds: [...currentShards], reason: 'static' };
        }
        if (decided) {
            // A connect triggered by the monitor already decided the set.
            return { shardIds: [...currentShards], reason: 'prepared' };
        }
        try {
            await negotiateRole();
            if (rebalancer) {
                const result = await rebalancer.initialClaim();
                currentShards = [...result.shardIds];
                decided = true;
                const label = currentShards.length ? currentShards.join(',') : 'none';
                logger.log(`[SHARD] ${identity.role} claimed shards ${label} (${result.reason})`);
                return result;
            }
            const result = await coordinator.claim();
            currentShards = result.shardIds;
            for (const shardId of result.owned || []) {
                const row = await findAssignmentEpoch(shardId);
                if (row != null) epochs[shardId] = row;
            }
            decided = true;
            const label = result.shardIds.length ? result.shardIds.join(',') : 'none';
            logger.log(`[SHARD] ${identity.role} claimed shards ${label} (${result.reason})`);
            return result;
        } catch (err) {
            logger.error('[SHARD] coordinator claim failed:', err.message);
            return { shardIds: [...currentShards], reason: 'coordinator_error', error: err.message };
        }
    }

    async function findAssignmentEpoch(shardId) {
        try {
            const rows = await shardStore.listAssignments();
            const row = rows.find(r => r.shardId === Number(shardId) && r.ownerRole === identity.role);
            return row ? row.epoch : null;
        } catch (_) {
            return null;
        }
    }

    /**
     * Serve EVERY shard from this process.
     *
     * The escape hatch for a fleet that cannot talk to the shard store: an
     * empty claim would otherwise leave every node standing by, which is
     * exactly "the bot is completely offline". Only the primary role calls
     * this, so at most one node serves (no dual-active).
     */
    function serveAllShards(target = client) {
        if (!enabled) return false;
        const count = Math.max(1, config.shardCount);
        currentShards = Array.from({ length: count }, (_, i) => i);
        decided = true;
        if (target && target.options) {
            target.options.shards = [...currentShards];
            target.options.shardCount = count;
        }
        return true;
    }

    /** Check the shard store before relying on it (boot diagnostics). */
    async function checkStore() {
        if (!enabled) return { ok: false, reason: 'disabled' };
        if (config.isStatic) return { ok: true, reason: 'static' };
        try {
            if (typeof shardStore.ensureTables === 'function') await shardStore.ensureTables();
            return { ok: true };
        } catch (err) {
            return { ok: false, error: err.message };
        }
    }

    /** Apply the claimed shards to the client (must run before client.login). */
    function applyToClient(target = client) {
        if (!enabled || !target || !target.options) return false;
        if (!currentShards.length) return false;
        target.options.shards = [...currentShards];
        target.options.shardCount = config.shardCount;
        return true;
    }

    /**
     * One monitor tick. Driven by the failover heartbeat's `onTick` so the
     * process runs exactly one scheduler (no extra timer, no duplicate work).
     */
    async function tick() {
        if (!enabled) return null;
        if (ticking) return lastTickResult;
        ticking = true;
        lastTickAt = Date.now();
        try {
            if (rebalancer) {
                lastTickResult = await rebalancer.tick();
                // A handoff spans two processes: the source releases on its
                // tick, the target claims on its next one. A heartbeat is 30s,
                // which would leave the shard unserved for that long. While a
                // handoff is in flight, follow up quickly — a single bounded
                // timer that stops as soon as the transfer completes.
                if (lastTickResult && (
                    (Array.isArray(lastTickResult.activeTransfers) && lastTickResult.activeTransfers.length)
                    || (Array.isArray(lastTickResult.moves) && lastTickResult.moves.length)
                )) {
                    scheduleHandoffFollowUp();
                }
                return lastTickResult;
            }
            if (!coordinator) return null;
            // Legacy dynamic mode: keep leases alive + notice a lost shard.
            await coordinator.renew();
            const live = shardState(client);
            const missing = currentShards.filter(id => !live.shardIds.includes(id));
            if (missing.length && !shardLost) {
                shardLost = true;
                logger.warn(`[SHARD] shards ${missing.join(',')} are no longer connected — run a restart to re-claim`);
            }
            return null;
        } catch (err) {
            structured.warn('monitor_tick_failed', { cluster: identity.role, error: err.message });
            return null;
        } finally {
            ticking = false;
        }
    }

    /**
     * Legacy interval renewal (dynamic mode only). `auto` mode piggybacks the
     * heartbeat, so it never starts a timer here.
     */
    function startLoop({ getClient = () => client, intervalMs = config.heartbeatMs } = {}) {
        if (!enabled || loop) return loop;
        if (config.isStatic || config.mode === 'auto') return null;
        loop = setInterval(() => {
            tick().catch(err => logger.warn('[SHARD] renew failed:', err.message));
            const live = shardState(getClient());
            const missing = currentShards.filter(id => !live.shardIds.includes(id));
            if (missing.length && !shardLost) {
                shardLost = true;
                logger.warn(`[SHARD] shards ${missing.join(',')} are no longer connected — run a restart to re-claim`);
            }
        }, Math.max(5000, intervalMs));
        if (loop.unref) loop.unref();
        return loop;
    }

    function stopLoop() {
        if (loop) clearInterval(loop);
        loop = null;
    }

    async function release() {
        stopLoop();
        if (!enabled) return [];
        if (rebalancer) {
            const held = Object.keys(epochs).map(Number);
            if (!held.length) return [];
            const released = await coordinator.releaseShards(held, { ...epochs }).catch(() => []);
            epochs = {};
            return released;
        }
        if (!coordinator) return [];
        return coordinator.release().catch(() => []);
    }

    function snapshot() {
        if (!enabled) {
            return Promise.resolve({ enabled: false, plan: {}, order: [], shardCount: 0, assignments: [], nodes: [], owned: [] });
        }
        if (config.isStatic) {
            const plan = planPreview();
            return Promise.resolve({
                enabled: true,
                mode: 'static',
                plan: plan.plan,
                order: plan.order,
                strategy: plan.strategy,
                shardCount: plan.shardCount,
                assignments: [],
                nodes: [],
                owned: [...currentShards],
            });
        }
        return coordinator.snapshot().then(s => ({
            enabled: true,
            mode: config.mode,
            ...s,
            owned: [...currentShards],
            epochs: { ...epochs },
            lastTickAt,
            rebalancer: rebalancer ? { state: rebalancer.reportedState, lastResult: lastTickResult } : null,
        }));
    }

    function planPreview() {
        const plan = planAssignment({ shardCount: config.shardCount, nodes: config.nodes, strategy: config.strategy });
        return { ...plan, mine: shardsFor(plan.plan, identity.role) };
    }

    /** Gateway adapter hooks (set once the client exists). */
    function setHooks(next = {}) {
        hooks = { ...hooks, ...next };
    }

    return {
        enabled,
        config,
        identity,
        coordinator,
        rebalancer,
        applier,
        claim,
        negotiateRole,
        applyToClient,
        serveAllShards,
        checkStore,
        telemetry,
        tick,
        startLoop,
        stopLoop,
        release,
        snapshot,
        planPreview,
        setHooks,
        get shardIds() { return [...currentShards]; },
        get epochs() { return { ...epochs }; },
        setShardIds(ids) {
            currentShards = [...new Set((ids || []).map(Number).filter(Number.isInteger))].sort((a, b) => a - b);
            decided = true;
            return [...currentShards];
        },
        get role() { return identity.role; },
        explicitRole,
        get shardLost() { return shardLost; },
        startedAt: STARTED_AT,
        MemoryShardStore,
    };
}

module.exports = { createShardRuntime, sameSet };
