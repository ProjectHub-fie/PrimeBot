/**
 * Shard runtime — the glue between the coordinator and this bot process.
 *
 * Responsibilities:
 *  - resolve the shard config + this node's identity,
 *  - claim this node's shards from the coordinator,
 *  - apply the claimed shard set to the discord.js client BEFORE login,
 *  - reconcile ownership on a timer: adopt newly assigned shards at runtime,
 *    hand shards back when a recovered node reclaims them, and release shards
 *    whose ownership this node lost (fencing),
 *  - publish shard/guild/CPU/RAM telemetry for the heartbeat,
 *  - renew leases and release them on shutdown.
 *
 * Everything is inert unless SHARD_COUNT is set, so a single-process
 * deployment behaves exactly as before.
 */

const os = require('os');
const { resolveShardConfig } = require('./config');
const { resolveNodeIdentity } = require('../nodeIdentity');
const { ShardCoordinator, MemoryShardStore } = require('./coordinator');
const { planAssignment, shardsFor } = require('./assignment');
const { ShardGatewayController } = require('./gateway');

const STARTED_AT = new Date();

function createShardRuntime({
    env = process.env,
    logger = console,
    store = null,
    client = null,
    gateway = null,
} = {}) {
    const identity = resolveNodeIdentity(env);
    const config = resolveShardConfig(env, { role: identity.role });
    const enabled = config.enabled;
    const explicitRole = String(env.NODE_ROLE || '').trim().length > 0;
    let roleCollisionWarned = false;

    let shardStore = store;
    if (enabled && !config.isStatic && !shardStore) {
        const { PostgresShardStore } = require('./store');
        shardStore = new PostgresShardStore();
    }

    const coordinator = enabled && !config.isStatic
        ? new ShardCoordinator({ store: shardStore, role: identity.role, nodeName: identity.nodeName, config, logger })
        : null;

    const gatewayController = enabled && !config.isStatic
        ? (gateway || new ShardGatewayController({ client, logger, delayMs: config.shardAddDelayMs }))
        : null;

    let currentShards = [];
    let lastCpu = process.cpuUsage();
    let lastCpuAt = Date.now();
    let loop = null;
    let reconciling = false;
    let shardLost = false;
    let gatewayUnsupportedWarned = false;
    let gatewayLostSince = null;
    let gatewayBlockedUntil = 0;
    let lastReconcile = null;
    let lastClaimLabel = null;
    let verificationFailedSince = null;
    // Per-shard gateway facts, fed by discord.js events (index.js) and by the
    // adoption controller. Ownership and READY are different things: the
    // registry can say this node owns shard 7 while its socket is down, and
    // that is exactly the state that makes a guild look offline.
    const gatewayState = new Map();

    function gatewayEntry(shardId) {
        const id = Number(shardId);
        let entry = gatewayState.get(id);
        if (!entry) {
            entry = {
                shardId: id,
                connected: false,
                ready: false,
                lastReadyAt: null,
                lastDisconnectAt: null,
                lastDisconnectReason: null,
                reconnectAttempts: 0,
                guildCount: null,
            };
            gatewayState.set(id, entry);
        }
        return entry;
    }

    /**
     * Record a gateway lifecycle event for one shard.
     *
     * `ready` is the only proof that Discord is serving the shard, so it is
     * tracked separately from the socket being open.
     */
    function noteGatewayEvent(type, shardId, detail = {}) {
        if (!enabled) return null;
        const id = Number(shardId);
        if (!Number.isInteger(id)) return null;
        const entry = gatewayEntry(id);
        switch (type) {
            case 'ready':
                entry.connected = true;
                entry.ready = true;
                entry.lastReadyAt = Date.now();
                entry.reconnectAttempts = 0;
                if (detail.guildCount != null) entry.guildCount = Number(detail.guildCount);
                break;
            case 'connect':
                entry.connected = true;
                break;
            case 'disconnect':
                entry.connected = false;
                entry.ready = false;
                entry.lastDisconnectAt = Date.now();
                entry.lastDisconnectReason = detail.reason || (detail.code != null ? `code_${detail.code}` : 'unknown');
                logger.warn(`[SHARD-FAILOVER] Shard ${id} gateway disconnected (${entry.lastDisconnectReason}) on ${identity.role}`);
                break;
            case 'reconnecting':
                entry.connected = false;
                entry.ready = false;
                entry.reconnectAttempts += 1;
                entry.lastDisconnectReason = detail.reason || entry.lastDisconnectReason || 'reconnecting';
                break;
            case 'error':
                entry.lastDisconnectReason = detail.reason || 'error';
                break;
            case 'guildCount':
                entry.guildCount = Number(detail.guildCount) || 0;
                break;
            default:
                break;
        }
        return { ...entry };
    }

    /** Snapshot of the gateway facts, keyed by shard id. */
    function gatewayDiagnostics() {
        const out = {};
        for (const [id, entry] of gatewayState) out[id] = { ...entry, role: identity.role };
        return out;
    }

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
        const collection = target && target.ws && target.ws.shards
            ? target.ws.shards
            : (target && target.shards ? target.shards : null);
        if (!collection || typeof collection[Symbol.iterator] !== 'function') {
            return { shardIds: [...currentShards], shardReady: 0, shardTotal: currentShards.length, shardReadyIds: [] };
        }
        const ids = [];
        const readyIds = [];
        let ready = 0;
        for (const shard of collection.values()) {
            const id = Number(shard.id);
            ids.push(id);
            if (Number(shard.status) === 0) {
                ready++;
                readyIds.push(id);
            }
        }
        return {
            shardIds: ids.length ? ids.sort((a, b) => a - b) : [...currentShards],
            shardReady: ready,
            shardTotal: ids.length || currentShards.length,
            // WHICH shards are READY (not just how many). The dashboard maps a
            // guild to its shard, so a count alone cannot say whether that
            // guild is being served.
            shardReadyIds: readyIds.sort((a, b) => a - b),
        };
    }

    /** Telemetry merged into the heartbeat row. */
    function telemetry(target = client) {
        const state = shardState(target);
        // A single-active standby (sharding disabled) reports nothing. An
        // active-active node always publishes its cluster shard count, even
        // while it owns no shards, so a mismatched SHARD_COUNT is visible
        // before it tries to reclaim.
        if (!state.shardTotal && !state.shardIds.length && !enabled) return null;
        return {
            shardIds: state.shardIds,
            shardReady: state.shardReady,
            shardReadyIds: state.shardReadyIds,
            shardTotal: state.shardTotal,
            startedAt: STARTED_AT,
            cpuPercent: cpuPercent(),
            ramMB: memoryMB(),
            ramTotalMB: Math.round(os.totalmem() / 1024 / 1024),
            maxShards: config.maxPerNode,
            // The cluster-wide Discord shard count, not this node's slice. A
            // recovered node whose SHARD_COUNT disagrees must not reclaim.
            shardCount: config.shardCount,
            pid: process.pid,
            version: process.env.npm_package_version || null,
            // The exact timing this process is using. The dashboard shows the
            // runtime values instead of the documented ones.
            timing: config.timing || null,
        };
    }

    /**
     * Pick a role that no other live process is reporting.
     * Only runs when NODE_ROLE is unset. A peer is identified by `pid` because
     * the heartbeat table is keyed by role (two hosts with the same role
     * overwrite one row — the pid is what tells them apart).
     */
    async function negotiateRole() {
        if (!enabled) return identity.role;
        if (config.isStatic) {
            if (!explicitRole) {
                logger.warn(
                    '[SHARD] SHARD_MODE=static without NODE_ROLE — every host plans sn1\'s shards and they will fight over shard 0. '
                    + 'Set NODE_ROLE=sn1/sn2/sn3 on each host.',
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
            const fresh = live.filter(n => n.ageMs != null && n.ageMs <= config.failureTimeoutMs);
            const free = config.nodes.find(role => !fresh.some(n => n.role === role));
            if (!free) return identity.role;
            const previous = identity.role;
            identity.role = free;
            coordinator.setRole(free);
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
            return { shardIds: [...currentShards], reason: 'static' };
        }
        try {
            await negotiateRole();
            const result = await coordinator.claim();
            currentShards = result.shardIds;
            const label = `${result.shardIds.length ? result.shardIds.join(',') : 'none'}|${result.reason}`;
            if (label !== lastClaimLabel) {
                lastClaimLabel = label;
                logger.log(`[SHARD] ${identity.role} claimed shards ${result.shardIds.length ? result.shardIds.join(',') : 'none'} (${result.reason})`);
            }
            return result;
        } catch (err) {
            logger.error('[SHARD] coordinator claim failed:', err.message);
            return { shardIds: [...currentShards], reason: 'coordinator_error', error: err.message };
        }
    }

    /**
     * Serve EVERY shard from this process — the escape hatch for a fleet that
     * cannot talk to the shard store. Only the primary role calls this, so at
     * most one node serves (no dual-active).
     */
    function serveAllShards(target = client) {
        if (!enabled) return false;
        const count = Math.max(1, config.shardCount);
        currentShards = Array.from({ length: count }, (_, i) => i);
        if (target && target.options) {
            target.options.shards = [...currentShards];
            target.options.shardCount = count;
        }
        return true;
    }

    function describeStore() {
        if (!shardStore) return 'none';
        const proto = Object.getOwnPropertyNames(Object.getPrototypeOf(shardStore) || {})
            .filter(name => name !== 'constructor');
        const own = Object.keys(shardStore);
        const methods = [...new Set([...proto, ...own])].sort();
        const name = (shardStore.constructor && shardStore.constructor.name) || 'object';
        return `${name}{${methods.join(',')}}`;
    }

    /**
     * Resolve a probe instead of assuming one method exists. `ensureTables` is
     * the schema hook; a store that has no schema (in-memory, or a future
     * adapter) answers with any read. Assuming `store.ensureTables` used to
     * fail with "shardStore.ensureTables is not a function" on a store that was
     * perfectly healthy, which read as "the registry is down".
     */
    function storeProbe() {
        if (!shardStore) return null;
        if (typeof shardStore.ensureTables === 'function') return () => shardStore.ensureTables();
        if (typeof shardStore.listNodes === 'function') return () => shardStore.listNodes();
        return null;
    }

    /** Check the shard store before relying on it (boot diagnostics). */
    async function checkStore() {
        if (!enabled) return { ok: false, reason: 'disabled' };
        if (config.isStatic) return { ok: true, reason: 'static' };
        const probe = storeProbe();
        if (!probe) {
            return {
                ok: false,
                reason: 'store_has_no_probe',
                error: `shard store exposes neither ensureTables() nor listNodes() (store: ${describeStore()})`,
            };
        }
        try {
            await probe();
            return { ok: true, store: describeStore() };
        } catch (err) {
            return { ok: false, error: err.message, store: describeStore() };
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

    /** Release specific shards this process can no longer serve. */
    async function releaseShards(shardIds = [], reason = 'released') {
        if (!enabled || !coordinator || !shardIds.length) return [];
        const released = await coordinator.releaseShards(shardIds).catch(() => []);
        if (released.length) {
            currentShards = currentShards.filter(id => !released.includes(id));
            await shardStore.recordEvent({
                type: reason,
                shardId: null,
                fromRole: identity.role,
                toRole: null,
                reason,
                detail: { shards: released },
            }).catch(() => {});
        }
        return released;
    }

    /**
     * A shard this node owns failed permanently (unrecoverable close code,
     * repeated reconnect failure). Release it immediately so a healthy peer can
     * take over; this process stays alive and re-claims later.
     */
    async function noteShardFailure(shardId, reason = 'shard_failure') {
        if (!enabled || config.isStatic) return false;
        const id = Number(shardId);
        if (!Number.isInteger(id) || !currentShards.includes(id)) return false;
        logger.warn(`[SHARD] shard ${id} failed (${reason}) — releasing ownership so a healthy peer can take over.`);
        if (gatewayController) await gatewayController.remove(id).catch(() => {});
        currentShards = currentShards.filter(value => value !== id);
        if (coordinator) await coordinator.releaseShards([id]).catch(() => {});
        await shardStore.recordEvent({
            type: 'shard_failure',
            shardId: id,
            fromRole: identity.role,
            toRole: null,
            reason,
        }).catch(() => {});
        return true;
    }

    /**
     * One reconciliation tick: renew/claim, verify the shards we still own,
     * then make the gateway match.
     */
    async function reconcile({ target = client } = {}) {
        if (!enabled || config.isStatic || !coordinator || reconciling) return lastReconcile;
        if (Date.now() < gatewayBlockedUntil) return lastReconcile;
        reconciling = true;
        try {
            const gatewayCapable = Boolean(gatewayController && gatewayController.supports());
            if (!gatewayCapable && !gatewayUnsupportedWarned) {
                gatewayUnsupportedWarned = true;
                logger.warn('[SHARD] runtime shard adoption is unavailable in this discord.js build — the shard set is fixed until a restart.');
            }

            // A DB read failure cannot grant new ownership, but it also means we
            // cannot prove we still own these shards. Keep serving through a
            // short blip; if verification stays unavailable for a whole lease,
            // drop the shards instead of risking split-brain with a peer that
            // can reach the registry.
            const verification = await coordinator.verifyOwnership(currentShards);
            const lost = verification.ok ? verification.lost : [];
            if (!verification.ok) {
                if (verificationFailedSince == null) verificationFailedSince = Date.now();
                const unverifiedMs = Date.now() - verificationFailedSince;
                if (unverifiedMs >= config.leaseMs) {
                    logger.error(`[SHARD] ownership unverifiable for ${Math.round(unverifiedMs / 1000)}s (${verification.error}) — dropping shards to avoid split-brain.`);
                    if (gatewayCapable) await gatewayController.apply([]).catch(() => {});
                    currentShards = [];
                } else {
                    logger.warn(`[SHARD] ownership verification skipped (${verification.error}) — retaining last verified shards for ${Math.round((config.leaseMs - unverifiedMs) / 1000)}s.`);
                }
                return lastReconcile;
            }
            verificationFailedSince = null;

            let result;
            if (gatewayCapable) {
                result = await coordinator.claim();
            } else {
                // Cannot adopt new shards: keep what we have alive, never claim
                // shards we could not serve.
                await coordinator.renew();
                result = {
                    shardIds: [...currentShards],
                    added: [], removed: [], released: [], changed: false,
                    reason: 'renew_only',
                };
            }

            const desired = result.shardIds.filter(id => !lost.includes(id));
            if (lost.length) {
                logger.warn(`[SHARD] ownership lost for shard(s) ${lost.join(',')} — dropping them (fenced).`);
            }

            if (gatewayCapable) {
                const applied = await gatewayController.apply(desired);
                const actual = Array.isArray(applied.current) ? applied.current : currentShards;
                for (const shardId of applied.added || []) noteGatewayEvent('connect', shardId);
                for (const shardId of applied.removed || []) {
                    const entry = gatewayEntry(shardId);
                    entry.connected = false;
                    entry.ready = false;
                    entry.guildCount = null;
                }
                const failed = desired.filter(id => !actual.includes(id));
                if (failed.length) {
                    logger.warn(`[SHARD] could not adopt shard(s) ${failed.join(',')} — releasing them so a peer can serve.`);
                    await coordinator.releaseShards(failed).catch(() => {});
                    await shardStore.recordEvent({
                        type: 'adopt_failed',
                        fromRole: identity.role,
                        reason: 'gateway_adopt_failed',
                        detail: { shards: failed, errors: applied.errors || [] },
                    }).catch(() => {});
                }
                currentShards = actual.filter(id => desired.includes(id));
            } else {
                currentShards = desired;
            }

            // Preferred ownership restored: the shard is back where the plan
            // wants it, which is the end of a recovery handover.
            if (result.added && result.added.length) {
                for (const shardId of result.added) {
                    const entry = gatewayEntry(shardId);
                    if (entry.ready) {
                        logger.log(`[SHARD-RECOVERY] Shard ${shardId} restored to preferred owner ${identity.role}`);
                    }
                }
            }

            // Gateway-lost watchdog: owning shards but no READY gateway for too
            // long means this node is not serving. Release so peers recover,
            // then pause claiming long enough for the gateway to reconnect.
            const state = shardState(target);
            if (currentShards.length > 0 && state.shardReady === 0) {
                if (gatewayLostSince == null) gatewayLostSince = Date.now();
                else if (Date.now() - gatewayLostSince >= config.gatewayLostTimeoutMs) {
                    logger.warn(`[SHARD] no shard has been READY for ${Math.round((Date.now() - gatewayLostSince) / 1000)}s — releasing ${currentShards.join(',')} so healthy peers can serve.`);
                    await shardStore.recordEvent({
                        type: 'gateway_lost',
                        fromRole: identity.role,
                        reason: 'gateway_not_ready',
                        detail: { shards: [...currentShards] },
                    }).catch(() => {});
                    await coordinator.release().catch(() => {});
                    currentShards = [];
                    gatewayLostSince = null;
                    gatewayBlockedUntil = Date.now() + Math.max(60000, config.heartbeatMs * 2);
                }
            } else if (state.shardReady > 0) {
                gatewayLostSince = null;
            }

            lastReconcile = {
                ...result,
                shardIds: [...currentShards],
                lost,
                gateway: { supported: gatewayCapable, ready: state.shardReady, total: state.shardTotal },
                at: Date.now(),
            };
            return lastReconcile;
        } catch (err) {
            logger.error('[SHARD] reconcile failed:', err.message);
            return lastReconcile;
        } finally {
            reconciling = false;
        }
    }

    /**
     * Reconcile + renew on a timer. One loop per process; no aggressive
     * polling (defaults to the heartbeat cadence and is unref'd).
     */
    function startLoop({ getClient = () => client, intervalMs = config.reconcileIntervalMs, onReconcile = null } = {}) {
        if (!enabled || loop) return loop;
        if (config.isStatic) return null;
        loop = setInterval(() => {
            const target = getClient();
            reconcile({ target })
                .then((result) => { if (result && typeof onReconcile === 'function') onReconcile(result); })
                .catch(err => logger.warn('[SHARD] reconcile tick failed:', err.message));
            const live = shardState(target);
            const missing = currentShards.filter(id => !live.shardIds.includes(id));
            if (missing.length && !shardLost) {
                shardLost = true;
                logger.warn(`[SHARD] shards ${missing.join(',')} are not connected — reconciliation will retry them`);
            }
            if (!missing.length) shardLost = false;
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
        if (!enabled || !coordinator) return [];
        return coordinator.release().catch(() => []);
    }

    function snapshot() {
        if (!enabled) {
            return Promise.resolve({ enabled: false, plan: {}, order: [], shardCount: 0, assignments: [], nodes: [], owned: [] });
        }
        if (config.isStatic) {
            const plan = planPreview();
            return Promise.resolve({
                enabled: true, mode: 'static', plan: plan.plan, order: plan.order,
                strategy: plan.strategy, shardCount: plan.shardCount,
                assignments: [], nodes: [], owned: [...currentShards],
            });
        }
        return coordinator.snapshot().then(s => ({ enabled: true, mode: config.mode, ...s }));
    }

    function planPreview() {
        const plan = planAssignment({ shardCount: config.shardCount, nodes: config.nodes, strategy: config.strategy });
        return { ...plan, mine: shardsFor(plan.plan, identity.role) };
    }

    return {
        enabled, config, identity, coordinator,
        gateway: gatewayController,
        claim, negotiateRole, applyToClient, serveAllShards, checkStore, telemetry,
        reconcile, startLoop, stopLoop, release, releaseShards, noteShardFailure,
        snapshot, planPreview, noteGatewayEvent, gatewayDiagnostics,
        get gatewaySupported() { return Boolean(gatewayController && gatewayController.supports()); },
        get gatewayDiagnosis() { return gatewayController ? gatewayController.diagnose() : { supported: false, missing: ['no gateway controller'] }; },
        get shardIds() { return [...currentShards]; },
        get role() { return identity.role; },
        get epochs() { return coordinator ? Object.fromEntries(coordinator._epochs) : {}; },
        get lastReconcile() { return lastReconcile; },
        explicitRole,
        get shardLost() { return shardLost; },
        startedAt: STARTED_AT,
        MemoryShardStore,
    };
}

module.exports = { createShardRuntime };
