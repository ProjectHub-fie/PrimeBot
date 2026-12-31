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
const closeCodes = require('./closeCodes');

const STARTED_AT = new Date();

// A CPU reading sampled over a window shorter than this is meaningless (the
// numerator and denominator are both near zero), so the last good reading is
// reused instead. Matches the heartbeat cadence's order of magnitude without
// being tied to it.
const CPU_SAMPLE_MIN_WINDOW_MS = 1000;

function createShardRuntime({
    env = process.env,
    logger = console,
    store = null,
    client = null,
    gateway = null,
    // Injectable so the adoption backoff / restart cooldown can be tested
    // deterministically; production always uses the wall clock.
    now = Date.now,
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
        ? (gateway || new ShardGatewayController({
            client,
            logger,
            delayMs: config.shardAddDelayMs,
            adoptTimeoutMs: config.adoptTimeoutMs,
            readyTimeoutMs: config.shardReadyTimeoutMs,
        }))
        : null;

    let currentShards = [];
    // "Serving" is a distinct fact from "owned" and from "gateway READY": it is
    // TRUE only while this process holds at least one shard. A node can be alive,
    // logged in and serving NOTHING (every shard given to a peer or released by
    // the gateway watchdog); that state is exactly what let SN3 sit degraded for
    // hours after its shards moved away, so it is tracked explicitly and
    // reported to the process (index.js arms the standby keep-alive from it).
    let serving = false;
    let idleReason = null;
    let idleSince = null;
    let servingHook = null;
    let lastCpu = process.cpuUsage();
    let lastCpuAt = Date.now();
    let lastCpuPct = null;
    let lastCpuPctAt = 0;
    // Adaptive reconcile bookkeeping. `fleetStable` is set from the last FULL
    // reconcile: true only when nothing moved, no peer was unhealthy and no
    // shard was blocked. While it holds, ticks only renew the lease; the full
    // (two-read) plan runs on `config.fullReconcileIntervalMs`.
    let lastFullReconcileAt = 0;
    let lastRenewAt = 0;
    let fleetStable = false;
    // Runtime adoption health. A shard whose adoption cannot be performed (or
    // keeps failing) is parked for the restart cooldown so the claim/release
    // churn stops writing to the registry every tick.
    let adoptionBlockedUntil = 0;
    let adoptionBlockReason = null;
    let reconcileFailures = 0;
    let lastReconcileError = null;
    let lastReconcileErrorAt = null;
    // Recoverable gateway closes per shard, used to decide when a shard that
    // discord.js keeps failing to reconnect should be handed to a peer.
    const disconnectFailures = new Map();
    let loop = null;
    let reconciling = false;
    // Per-shard adoption bookkeeping. Releasing a shard on the FIRST failed
    // adoption made two survivors ping-pong it: each claims it, fails the same
    // way (same discord.js, same Identify limits), releases it, and the peer
    // repeats — an endless claim/release loop with a database write each time and
    // no guild ever served. A shard is now retried with exponential backoff and
    // only released for a peer after `adoptMaxFailures`.
    const adoptState = new Map();
    // Shards this node took over from a peer and has not yet seen READY. The
    // transfer is only "complete" when the runtime reports the shard connected —
    // a database row is not a served shard.
    const pendingTransfers = new Map();
    // Bounded history for the status surfaces: a transfer is only "complete"
    // when Discord confirmed READY (or RESUMED) for the shard on this node, and a
    // "failed" transfer is one this node gave up on (released to a peer).
    const completedTransfers = [];
    const failedTransfers = [];
    let lastTransferVerifiedAt = null;
    // Shards this process gave up on, and until when it must not claim them
    // again. Prevents release -> claim -> fail loops on a shard this build/host
    // cannot serve.
    const releasedUntil = new Map();
    const TRANSFER_HISTORY = 20;
    // Shards this node has CLAIMED and means to serve, whether or not the
    // gateway session is up yet. Published as owned in the heartbeat so the
    // planner does not treat "adoption still in progress" as "stale row, take it
    // away" — that bounce is what made a failing adoption loop forever.
    let desiredShards = [];
    let restartHook = null;
    let restartStatus = null;
    let lastRestartRequestAt = 0;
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

    /**
     * Record a serving transition and notify the process once per change.
     *
     * Ownership, READY and liveness are three different questions; this answers
     * only "does this process hold a shard right now". A node that stops
     * serving must not look healthy to itself, and it must not silently drop
     * out of the fleet either.
     */
    function setServing(next, reason = null) {
        const was = serving;
        serving = Boolean(next);
        if (serving) {
            idleReason = null;
            idleSince = null;
        } else if (!was || reason) {
            idleReason = reason || idleReason || 'no_shards';
            idleSince = idleSince || Date.now();
        }
        if (was !== serving && typeof servingHook === 'function') {
            try {
                servingHook({ serving, reason: idleReason, shardIds: [...currentShards], at: Date.now() });
            } catch (err) {
                logger.warn('[SHARD] serving hook failed:', err.message);
            }
        }
        return serving;
    }

    function gatewayEntry(shardId) {
        const id = Number(shardId);
        let entry = gatewayState.get(id);
        if (!entry) {
            entry = {
                shardId: id,
                connected: false,
                ready: false,
                lastReadyAt: null,
                lastResumedAt: null,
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
     * The transfer of `shardId` to this node is verified: Discord confirmed READY
     * (or RESUMED) and the shard is serving its guilds.
     *
     * Called from the gateway event AND from the reconcile verification pass, so
     * a missed event cannot leave a served shard looking "pending" forever.
     */
    function completeTransfer(shardId, { via = 'ready' } = {}) {
        const id = Number(shardId);
        const transfer = pendingTransfers.get(id);
        if (!transfer) return null;
        pendingTransfers.delete(id);
        const verifiedAt = now();
        const record = {
            shardId: id,
            fromRole: transfer.fromRole || null,
            epoch: transfer.epoch == null ? null : transfer.epoch,
            at: transfer.at,
            verifiedAt,
            tookMs: transfer.at ? verifiedAt - transfer.at : null,
            attempts: transfer.attempts || 0,
            via,
            role: identity.role,
        };
        completedTransfers.unshift(record);
        if (completedTransfers.length > TRANSFER_HISTORY) completedTransfers.length = TRANSFER_HISTORY;
        lastTransferVerifiedAt = verifiedAt;
        // The shard is serving: clear the adoption failure history so a future
        // unrelated blip starts from a fresh budget.
        const adopt = adoptEntry(id);
        adopt.attempts = 0;
        adopt.nextAttemptAt = 0;
        adopt.lastError = null;
        logger.log(`[SHARD-TRANSFER] complete: shard ${id}`
            + `${record.fromRole ? ` old=${record.fromRole} new=${identity.role}` : ''}`
            + `${record.tookMs == null ? '' : ` in ${Math.round(record.tookMs / 1000)}s`}`
            + ` — READY on ${identity.role} (via ${via})`);
        return record;
    }

    /** The transfer of `shardId` cannot be completed by this node. */
    function failTransfer(shardId, reason = 'transfer_failed', detail = {}) {
        const id = Number(shardId);
        const transfer = pendingTransfers.get(id);
        if (!transfer) return null;
        pendingTransfers.delete(id);
        const record = {
            shardId: id,
            fromRole: transfer.fromRole || null,
            epoch: transfer.epoch == null ? null : transfer.epoch,
            at: transfer.at,
            failedAt: now(),
            attempts: transfer.attempts || 0,
            reason,
            detail,
            role: identity.role,
        };
        failedTransfers.unshift(record);
        if (failedTransfers.length > TRANSFER_HISTORY) failedTransfers.length = TRANSFER_HISTORY;
        logger.error(`[SHARD-TRANSFER] failed: shard ${id}`
            + `${record.fromRole ? ` old=${record.fromRole} new=${identity.role}` : ''}`
            + ` — ${reason} after ${record.attempts || 0} attempt(s) (adopted=false)`);
        return record;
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
                if (gatewayController && typeof gatewayController.noteReady === 'function') gatewayController.noteReady(id);
                completeTransfer(id, { via: 'ready' });
                // A successful reconnect clears the failure streak so a future
                // one-off blip starts counting from zero again.
                disconnectFailures.delete(id);
                if (detail.guildCount != null) entry.guildCount = Number(detail.guildCount);
                break;
            case 'resumed':
                // RESUMED is Discord's proof that the shard is serving again. It
                // used to be recorded as a mere `connect`, so a shard that
                // resumed was 'connected but not ready' forever and its transfer
                // never completed.
                entry.connected = true;
                entry.ready = true;
                entry.lastReadyAt = Date.now();
                entry.lastResumedAt = Date.now();
                entry.reconnectAttempts = 0;
                if (gatewayController && typeof gatewayController.noteReady === 'function') {
                    gatewayController.noteReady(id, { resumed: true });
                }
                completeTransfer(id, { via: 'resumed' });
                disconnectFailures.delete(id);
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

    /** Remember that this node gave up a shard, and for how long. */
    function markReleased(shardIds = [], reason = 'released') {
        const until = now() + Math.max(60000, config.releasedShardCooldownMs || 600000);
        for (const shardId of shardIds) {
            const id = Number(shardId);
            if (Number.isInteger(id)) releasedUntil.set(id, { until, reason, at: now() });
        }
    }

    /** Shards still inside their post-release cooldown (never claimed again yet). */
    function releasedShardIds() {
        const at = now();
        for (const [id, entry] of releasedUntil) {
            if (entry.until <= at) releasedUntil.delete(id);
        }
        return [...releasedUntil.keys()];
    }

    /**
     * Shards this node means to serve, excluding any it just gave up on.
     *
     * A released shard must NOT be published as owned: the dashboard's ownership
     * fallback reads `shard_ids`, so leaving it there would make the registry say
     * "unowned" while the heartbeat said "owned by sn1" — the guild would keep
     * being attributed to the node that cannot serve it.
     */
    function ownedDesiredShards() {
        const skip = new Set(releasedShardIds());
        return desiredShards.filter(id => !skip.has(Number(id)));
    }

    function releasedSnapshot() {
        const at = now();
        return [...releasedUntil.entries()]
            .filter(([, entry]) => entry.until > at)
            .map(([shardId, entry]) => ({
                shardId,
                reason: entry.reason,
                releasedAt: entry.at,
                retryAfterMs: Math.max(0, entry.until - at),
            }))
            .sort((a, b) => a.shardId - b.shardId);
    }

    /** Snapshot of the gateway facts, keyed by shard id. */
    function gatewayDiagnostics() {
        const out = {};
        for (const [id, entry] of gatewayState) out[id] = { ...entry, role: identity.role };
        return out;
    }

    /**
     * Give the runtime the Discord client it will adopt shards into.
     *
     * `createShardRuntime()` runs at the top of index.js, before `new Client()`
     * exists, so the gateway controller was constructed with `client: null` and
     * `supports()` could only answer "unsupported" — every failover transfer
     * then requested a restart it could not perform. The client is wired here
     * once it exists (and again on every applyToClient, defensively).
     */
    /**
     * Detach one shard from the gateway, tolerating an adapter without `remove`
     * (test doubles, older controllers): the reconcile must never fail because a
     * cleanup hook is missing.
     */
    async function detachShard(shardId) {
        if (!gatewayController || typeof gatewayController.remove !== 'function') return;
        await gatewayController.remove(shardId).catch(() => {});
    }

    function setClient(next) {
        client = next || null;
        if (gatewayController && typeof gatewayController.setClient === 'function') {
            gatewayController.setClient(client);
        }
        return client;
    }

    /** Three-state adoption capability: supported | pending | unsupported. */
    function adoptionInfo() {
        if (!gatewayController) {
            return { supported: false, pending: false, missing: ['no gateway controller (static mode?)'] };
        }
        if (typeof gatewayController.diagnose === 'function') return gatewayController.diagnose();
        // A gateway adapter without `diagnose` (test doubles, older adapters)
        // is judged by `supports()` alone; it has no pending concept.
        const supported = typeof gatewayController.supports === 'function'
            ? Boolean(gatewayController.supports())
            : true;
        return { supported, pending: false, missing: supported ? [] : ['adoption unsupported'] };
    }

    /** Shard ids the gateway layer actually has a session for right now. */
    function attachedShardIds(target = client) {
        const state = shardState(target);
        return state.shardIds;
    }

    /**
     * Ownership is a database fact; serving is a runtime fact. They are reported
     * separately so "we own shard 2" can never be mistaken for "we serve shard 2".
     */
    function runtimeSummary(target = client) {
        const state = shardState(target);
        const adoption = adoptionInfo();
        // `attached` is the GATEWAY truth. When the client has not reported yet
        // the planned set is not an attachment, so it is not counted as serving.
        const attached = state.known ? state.shardIds : [];
        return {
            attachedShardIds: attached,
            readyShardIds: state.shardReadyIds,
            ownedShardIds: [...new Set([...currentShards, ...ownedDesiredShards()])].sort((a, b) => a - b),
            serving: attached.length > 0,
            transfers: transferSnapshot(),
            gateway: gatewaySnapshot(target),
            guilds: guildSnapshot(target),
            adoption: {
                supported: Boolean(adoption.supported),
                pending: Boolean(adoption.pending),
                missing: adoption.missing || [],
                blockedUntil: adoptionBlockedUntil > Date.now() ? adoptionBlockedUntil : null,
                blockReason: adoptionBlockReason,
            },
            reconcile: {
                failures: reconcileFailures,
                lastError: lastReconcileError,
                lastErrorAt: lastReconcileErrorAt,
            },
        };
    }

    /**
     * What this process actually has in its guild cache.
     *
     * Authoritative for THIS node's slice: a guild can be in the bot's membership
     * (Discord REST) and still not be delivered to this process (its shard is not
     * READY, or Discord sent GUILD_CREATE with `unavailable: true`). Publishing
     * the counts and the unavailable ids is what lets the dashboard tell "the
     * node is healthy" apart from "this guild is reachable".
     *
     * `unavailableIds` is bounded (`GUILD_UNAVAILABLE_REPORT_LIMIT`): a fleet-wide
     * heartbeat must stay small even for a very large bot.
     */
    const GUILD_UNAVAILABLE_REPORT_LIMIT = 50;
    let lastGuildSyncAt = null;
    function guildSnapshot(target = client) {
        const cache = target && target.guilds && target.guilds.cache ? target.guilds.cache : null;
        if (!cache || typeof cache.values !== 'function') {
            return { total: null, available: null, unavailableCount: null, unavailableIds: [], byShard: null, syncedAt: null };
        }
        let total = 0;
        let available = 0;
        const unavailableIds = [];
        const byShard = {};
        for (const guild of cache.values()) {
            if (!guild) continue;
            total += 1;
            const shardId = Number(guild.shardId);
            if (Number.isInteger(shardId)) byShard[shardId] = (byShard[shardId] || 0) + 1;
            if (guild.available === false) {
                unavailableIds.push(String(guild.id));
            } else {
                available += 1;
            }
        }
        lastGuildSyncAt = Date.now();
        return {
            total,
            available,
            unavailableCount: unavailableIds.length,
            unavailableIds: unavailableIds.slice(0, GUILD_UNAVAILABLE_REPORT_LIMIT),
            unavailableTruncated: unavailableIds.length > GUILD_UNAVAILABLE_REPORT_LIMIT,
            byShard,
            syncedAt: lastGuildSyncAt,
        };
    }

    /**
     * Per-shard gateway facts, merged from the live verification and the events
     * this process recorded (disconnect reason, reconnect attempts, guild count).
     */
    function gatewaySnapshot(target = client) {
        let live = null;
        if (gatewayController && typeof gatewayController.shardDiagnostics === 'function') {
            try { live = gatewayController.shardDiagnostics(); } catch (_) { live = null; }
        }
        const shards = new Map();
        const add = (row) => {
            const id = Number(row && row.shardId);
            if (!Number.isInteger(id)) return;
            const prev = shards.get(id) || { shardId: id };
            shards.set(id, { ...prev, ...row, shardId: id });
        };
        for (const row of (live && live.shards) || []) add(row);
        for (const [id, entry] of gatewayState) {
            add({
                shardId: id,
                ready: entry.ready === true ? true : undefined,
                connected: entry.connected === true ? true : undefined,
                lastReadyAt: entry.lastReadyAt,
                lastResumedAt: entry.lastResumedAt,
                lastDisconnectAt: entry.lastDisconnectAt,
                lastDisconnectReason: entry.lastDisconnectReason,
                reconnectAttempts: entry.reconnectAttempts,
                guildCount: entry.guildCount,
            });
        }
        const rows = [...shards.values()]
            .map(row => ({
                shardId: row.shardId,
                attached: row.attached === true || row.connected === true,
                ready: row.ready === true,
                socketStatus: row.socketStatusName || null,
                wrapperStatus: row.wrapperStatusName || null,
                readyAt: row.readyAt || row.lastReadyAt || null,
                resumedAt: row.resumedAt || row.lastResumedAt || null,
                lastAckAt: row.lastAckAt || null,
                lastDisconnectAt: row.lastDisconnectAt || null,
                lastDisconnectReason: row.lastDisconnectReason || null,
                reconnectAttempts: row.reconnectAttempts == null ? null : Number(row.reconnectAttempts),
                guildCount: row.guildCount == null ? null : Number(row.guildCount),
            }))
            .sort((a, b) => a.shardId - b.shardId);
        const attached = rows.filter(r => r.attached);
        const ready = rows.filter(r => r.ready);
        return {
            shards: rows,
            attached: attached.map(r => r.shardId),
            ready: ready.map(r => r.shardId),
            resumed: rows.filter(r => r.ready && r.resumedAt != null).map(r => r.shardId),
            connected: attached.length,
            readyCount: ready.length,
            resumedCount: ready.filter(r => r.resumedAt != null).length,
            lastReadyAt: ready.reduce((max, r) => Math.max(max, Number(r.readyAt) || 0), 0) || null,
            lastAckAt: rows.reduce((max, r) => Math.max(max, Number(r.lastAckAt) || 0), 0) || null,
        };
    }

    function transferSnapshot() {
        const pending = [...pendingTransfers.entries()]
            .map(([shardId, t]) => ({
                shardId,
                fromRole: t.fromRole || null,
                epoch: t.epoch == null ? null : t.epoch,
                startedAt: t.at || null,
                ageMs: t.at ? Math.max(0, Date.now() - t.at) : null,
                attempts: t.attempts || 0,
                lastReason: t.lastReason || null,
            }))
            .sort((a, b) => a.shardId - b.shardId);
        return {
            pending,
            pendingShardIds: pending.map(p => p.shardId),
            completed: completedTransfers.slice(0, 5),
            failed: failedTransfers.slice(0, 5),
            failedCount: failedTransfers.length,
            completedCount: completedTransfers.length,
            lastVerifiedAt: lastTransferVerifiedAt,
        };
    }

    function cpuPercent() {
        // Sampling resets the process.cpuUsage() window, so calling it twice in
        // quick succession (telemetry + a status read, or two heartbeats inside
        // one tick) computes the delta over a few milliseconds and can report a
        // wildly inflated percentage. That false spike then pushed a healthy
        // node over SHARD_MAX_CPU_PCT and made it refuse failover shards. Only
        // recompute when a meaningful window has elapsed; otherwise reuse the
        // last reading.
        const now = Date.now();
        if (lastCpuPct != null && now - lastCpuPctAt < CPU_SAMPLE_MIN_WINDOW_MS) return lastCpuPct;
        try {
            const usage = process.cpuUsage(lastCpu);
            const elapsedMs = Math.max(1, now - lastCpuAt);
            lastCpu = process.cpuUsage();
            lastCpuAt = now;
            const pct = ((usage.user + usage.system) / 1000) / elapsedMs * 100;
            lastCpuPct = Math.max(0, Math.min(999, Math.round(pct * 10) / 10));
            lastCpuPctAt = now;
            return lastCpuPct;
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
            // No gateway collection at all (static mode / pre-login): the shard
            // set is the PLAN, not an observed attachment.
            return { shardIds: [...currentShards], shardReady: 0, shardTotal: currentShards.length, shardReadyIds: [], known: false };
        }
        const ids = [];
        const readyIds = [];
        let ready = 0;
        for (const shard of collection.values()) {
            const id = Number(shard.id);
            const status = Number(shard.status);
            // discord.js wrapper tombstones (released shards) and Idle entries are
            // NOT attachments: 5 = Disconnected, 3 = Idle. The wrapper is kept in
            // the collection on purpose (discord.js dereferences it unguarded), so
            // it must be filtered here or a released shard would be published as
            // owned forever.
            if (status === 5 || status === 3) continue;
            ids.push(id);
            if (status === 0) {
                ready++;
                readyIds.push(id);
            }
        }
        // An empty collection is only meaningful once the client is ready: before
        // login the shards do not exist yet, so the planned set is the best
        // information available. After READY, an empty collection is a fact —
        // nothing is attached.
        const readyClient = typeof target?.isReady === 'function' ? Boolean(target.isReady()) : false;
        const known = ids.length > 0 || readyClient;
        return {
            shardIds: ids.length ? ids.sort((a, b) => a - b) : (known ? [] : [...currentShards]),
            shardReady: ready,
            shardTotal: ids.length || (known ? 0 : currentShards.length),
            known,
            // WHICH shards are READY (not just how many). The dashboard maps a
            // guild to its shard, so a count alone cannot say whether that
            // guild is being served.
            shardReadyIds: readyIds.sort((a, b) => a - b),
        };
    }

    /** Telemetry merged into the heartbeat row. */
    function telemetry(target = client) {
        const state = shardState(target);
        const runtime = runtimeSummary(target);
        const attached = runtime.attachedShardIds;
        // A single-active standby (sharding disabled) reports nothing. An
        // active-active node always publishes its cluster shard count, even
        // while it owns no shards, so a mismatched SHARD_COUNT is visible
        // before it tries to reclaim.
        if (!state.shardTotal && !state.shardIds.length && !enabled) return null;
        // Owned ≠ connected. A claimed shard whose adoption is still retrying is
        // published as owned (so the planner does not release it mid-adoption)
        // while `shardReadyIds` keeps it out of the READY set, so its guilds are
        // still reported as offline until the gateway actually serves it.
        const pendingOwned = ownedDesiredShards();
        const ownedPending = serving || pendingOwned.length
            ? pendingOwned.filter(id => !state.shardIds.includes(id))
            : [];
        return {
            shardIds: ownedPending.length ? [...state.shardIds, ...ownedPending].sort((a, b) => a - b) : state.shardIds,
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
            // Serving state: a node that owns nothing must say so, with the
            // reason, instead of looking identical to a healthy one.
            serving,
            idleReason: serving ? null : idleReason,
            // Clamped: a clock that steps backwards must not report a negative idle time.
            idleForMs: !serving && idleSince != null ? Math.max(0, Date.now() - idleSince) : 0,
            // Shard transfers: a transfer is only "complete" after Discord
            // confirmed READY (or RESUMED) for the shard on this node. `pending`
            // is exactly "the database says we own it and nothing is serving it
            // yet", which is what makes a guild look offline on a healthy node.
            transfers: runtime.transfers,
            // Shards this node gave up on and will not re-claim until the
            // cooldown passes — the honest reason a shard is unowned.
            releasedShards: releasedSnapshot(),
            // Per-shard gateway facts (READY/RESUMED/ack/status/reconnects).
            gatewayShards: runtime.gateway,
            // This node's own guild cache: authoritative for its slice.
            guilds: runtime.guilds,
            // The exact timing this process is using. The dashboard shows the
            // runtime values instead of the documented ones.
            timing: config.timing || null,
            // Process health, gateway health and shard serving are three
            // independent facts. They ride the existing `shard_timing` JSONB
            // column under `lifecycle` (no schema change), so the dashboard can
            // say "process up, owns shard 2, gateway not attached" instead of
            // collapsing everything into one heartbeat age.
            lifecycle: {
                process: {
                    pid: process.pid,
                    startedAt: STARTED_AT,
                    uptimeSeconds: Math.round(process.uptime()),
                    nodeVersion: process.version,
                    ramMB: memoryMB(),
                    cpuPercent: cpuPercent(),
                },
                gateway: {
                    attachedShardIds: attached,
                    readyShardIds: runtime.readyShardIds,
                    adoption: runtime.adoption,
                    connectedCount: runtime.gateway ? runtime.gateway.connected : null,
                    readyCount: runtime.gateway ? runtime.gateway.readyCount : null,
                    resumedCount: runtime.gateway ? runtime.gateway.resumedCount : null,
                    shards: runtime.gateway ? runtime.gateway.shards : [],
                    lastReadyAt: runtime.gateway ? runtime.gateway.lastReadyAt : null,
                    lastAckAt: runtime.gateway ? runtime.gateway.lastAckAt : null,
                },
                ownership: {
                    ownedShardIds: runtime.ownedShardIds,
                    attachedShardIds: attached,
                    // TRUE only when at least one owned shard has a gateway
                    // session. Database ownership alone is never "serving".
                    serving: runtime.serving,
                    idleReason: runtime.serving ? null : (idleReason || 'no_shards'),
                },
                guilds: runtime.guilds,
                transfers: runtime.transfers,
            // Shards this node gave up on and will not re-claim until the
            // cooldown passes — the honest reason a shard is unowned.
            releasedShards: releasedSnapshot(),
                reconcile: runtime.reconcile,
                restart: restartStatus,
            },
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
    function adoptEntry(shardId) {
        const id = Number(shardId);
        let entry = adoptState.get(id);
        if (!entry) {
            entry = { shardId: id, attempts: 0, nextAttemptAt: 0, lastError: null, lastReason: null };
            adoptState.set(id, entry);
        }
        return entry;
    }

    /**
     * Clear adoption bookkeeping only for shards this node neither serves nor
     * owns any more. Keeping the entries for owned-but-not-yet-adopted shards is
     * what makes the retry bound reachable: clearing them every tick reset the
     * counter to 0 and a failing adoption retried forever.
     */
    function clearAdoptState(keep = []) {
        const alive = new Set([...keep, ...desiredShards].map(Number));
        for (const id of [...adoptState.keys()]) if (!alive.has(id)) adoptState.delete(id);
    }

    function adoptBackoffMs(attempts) {
        const base = Math.max(1000, Number(config.adoptBackoffMs) || 30000);
        const cap = Math.max(base, Number(config.adoptBackoffMaxMs) || 600000);
        return Math.min(cap, base * (2 ** Math.max(0, attempts - 1)));
    }

    /**
     * Ask the process to restart so the claimed shard set is applied at login.
     *
     * This is the supported host lifecycle (`npm start` → `start-bot.js` →
     * `index.js`, exit code 75 → relaunch), not a spawn-as-root trick. Without it
     * a node that cannot adopt a shard at runtime keeps ownership of a shard it
     * cannot serve, or stands by while the shard stays dark.
     */
    async function requestRestartForAdoption(reason, shardIds = []) {
        const cooldown = Math.max(60000, Number(config.restartCooldownMs) || 600000);
        const at = now();
        if (at - lastRestartRequestAt < cooldown) {
            logger.warn(`[SHARD-TRANSFER] restart for ${reason} suppressed — last request ${Math.round((at - lastRestartRequestAt) / 1000)}s ago (cooldown ${Math.round(cooldown / 1000)}s)`);
            return { requested: false, reason: 'cooldown' };
        }
        lastRestartRequestAt = at;
        const detail = { reason, shardIds: [...shardIds], role: identity.role };
        await shardStore.recordEvent({
            type: 'restart_required', shardId: null, fromRole: identity.role, toRole: null,
            reason, detail,
        }).catch(() => {});
        if (typeof restartHook !== 'function') {
            logger.error(`[SHARD-TRANSFER] ${identity.role} cannot adopt shard(s) ${shardIds.join(',') || 'none'} (${reason}) `
                + 'and has no restart mechanism — restart this node manually to apply its shard set.');
            restartStatus = {
                requested: false, accepted: false, reason: 'no_restart_hook',
                shardIds: [...shardIds], at: Date.now(),
                action: 'restart this node manually (or run it with `npm start` so it can self-restart)',
            };
            return restartStatus;
        }
        try {
            const result = (await restartHook(detail)) || { accepted: true, reason: 'restart_requested' };
            const accepted = result.accepted !== false;
            restartStatus = {
                requested: true,
                accepted,
                reason: result.reason || (accepted ? 'supervised_restart' : 'restart_refused'),
                mode: result.mode || null,
                action: result.action || null,
                delayMs: result.delayMs == null ? null : Number(result.delayMs),
                shardIds: [...shardIds],
                at: Date.now(),
            };
            logger.warn(`[SHARD-TRANSFER] restart requested for ${reason} (shard(s) ${shardIds.join(',') || 'none'}): `
                + `${accepted ? 'accepted' : `refused (${restartStatus.reason})`}`
                + `${restartStatus.mode ? ` [${restartStatus.mode}]` : ''}`);
            return restartStatus;
        } catch (err) {
            logger.error(`[SHARD-TRANSFER] restart request failed: ${err.message}`);
            restartStatus = {
                requested: false, accepted: false, reason: 'hook_error',
                shardIds: [...shardIds], at: Date.now(), error: err.message,
                action: 'restart this node manually',
            };
            return restartStatus;
        }
    }

    async function claim() {
        if (!enabled) return { shardIds: [], reason: 'disabled' };
        if (config.isStatic) {
            const plan = planAssignment({ shardCount: config.shardCount, nodes: config.nodes, strategy: config.strategy });
            currentShards = shardsFor(plan.plan, identity.role);
            setServing(currentShards.length > 0, currentShards.length ? null : 'no_shards');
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
            const result = await coordinator.claim({ exclude: releasedShardIds() });
            currentShards = result.shardIds;
            setServing(currentShards.length > 0, currentShards.length ? null : (result.reason || 'no_shards'));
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
        setServing(true);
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
        const diagnostics = typeof shardStore.diagnostics === 'function' ? shardStore.diagnostics() : null;
        const probe = storeProbe();
        if (!probe) {
            return {
                ok: false,
                reason: 'store_has_no_probe',
                error: `shard store exposes neither ensureTables() nor listNodes() (store: ${describeStore()})`,
                diagnostics,
            };
        }
        try {
            await probe();
            return { ok: true, store: describeStore(), diagnostics };
        } catch (err) {
            return {
                ok: false,
                error: err.message,
                store: describeStore(),
                diagnostics,
                retryIntervalMs: Math.max(5000, config.heartbeatMs),
                impact: 'ownership reads and claims fail closed; the standby loop retries; handovers pause until the registry is reachable',
            };
        }
    }

    /** Apply the claimed shards to the client (must run before client.login). */
    function applyToClient(target = client) {
        if (target && target !== client) setClient(target);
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
            fleetStable = false;
            for (const id of released) failTransfer(id, reason);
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
     * Handle a gateway close for a shard.
     *
     * discord.js re-emits `shardDisconnect` for every close and reconnects the
     * recoverable ones itself. Releasing ownership on those caused a
     * release/adopt loop (shard churn, repeated initialisation and a CPU spike)
     * every time the connection hiccupped. Only a fatal/graceful close — or a
     * shard that keeps failing past `SHARD_RECONNECT_FAILURE_THRESHOLD` — is
     * released for a peer.
     *
     * @returns {Promise<{ released: boolean, attempts: number, code: string }>}
     */
    async function noteShardDisconnect(shardId, code, { reason = null } = {}) {
        const id = Number(shardId);
        const label = closeCodes.describeCloseCode(code);
        if (!enabled || config.isStatic || !Number.isInteger(id)) {
            return { released: false, attempts: 0, code: label };
        }
        const entry = gatewayEntry(id);
        entry.connected = false;
        entry.ready = false;
        entry.lastDisconnectAt = Date.now();
        entry.lastDisconnectReason = reason || label;

        if (closeCodes.shouldReleaseOwnership(code)) {
            const owned = currentShards.includes(id);
            if (owned) {
                logger.warn(`[SHARD] shard ${id} closed with ${label} (${reason || 'close'}) — discord.js will not reconnect it; releasing ownership so a healthy peer can serve it.`);
            }
            disconnectFailures.delete(id);
            await noteShardFailure(id, `close_${label}`);
            return { released: owned, attempts: 1, code: label };
        }

        // Recoverable: let discord.js reconnect. Count consecutive failures and
        // release only once the shard has clearly stopped recovering.
        const now = Date.now();
        const prev = disconnectFailures.get(id);
        const windowStart = prev && now - prev.firstAt <= config.disconnectFailureWindowMs ? prev.firstAt : now;
        const attempts = prev && now - prev.firstAt <= config.disconnectFailureWindowMs ? prev.count + 1 : 1;
        disconnectFailures.set(id, { count: attempts, firstAt: windowStart, lastAt: now });

        if (attempts >= config.disconnectFailureThreshold) {
            const owned = currentShards.includes(id);
            logger.warn(`[SHARD] shard ${id} failed ${attempts}x within ${Math.round((now - windowStart) / 1000)}s (${label}) — releasing ownership so a healthy peer can serve it.`);
            disconnectFailures.delete(id);
            await noteShardFailure(id, `repeated_${label}`);
            return { released: owned, attempts, code: label };
        }

        logger.log(`[SHARD] shard ${id} ${label} (${reason || 'close'}) — keeping ownership, discord.js will reconnect (failure ${attempts}/${config.disconnectFailureThreshold}).`);
        return { released: false, attempts, code: label };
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
        fleetStable = false;
        failTransfer(id, reason);
        markReleased([id], reason);
        await detachShard(id);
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

    /** True while the bot is handling Discord activity (defaults to busy). */
    function botBusy() {
        try {
            const gate = require('../activityGate');
            return typeof gate.isIdle === 'function' ? !gate.isIdle() : true;
        } catch (_) {
            return true;
        }
    }

    /**
     * Should this tick run the FULL plan (two registry reads + claims)?
     *
     * A stable, idle fleet only needs its lease renewed, which is one UPDATE.
     * Failover still completes because (a) the lease is renewed every tick and
     * (b) a full sweep runs at least every `fullReconcileIntervalMs`, while a
     * shard is only claimable after its lease lapses anyway. As soon as the bot
     * is in use, or anything moved on the last sweep, the full plan runs on
     * every tick so failover stays as fast as before.
     */
    function shouldFullReconcile(now = Date.now()) {
        if (!currentShards.length) return true;          // a standby must find work fast
        if (!fleetStable) return true;                   // churn: keep the fast path
        if (botBusy()) return true;                      // users are active: stay snappy
        const interval = config.fullReconcileIntervalMs || 0;
        return interval <= 0 || now - lastFullReconcileAt >= interval;
    }

    /**
     * Owning shards but no READY gateway for too long means this node is not
     * serving. Release so peers recover, then pause claiming long enough for the
     * gateway to reconnect. Runs on cheap and full ticks alike (in-memory).
     */
    async function gatewayWatchdog(target) {
        const state = shardState(target);
        if (currentShards.length > 0 && state.shardReady === 0) {
            if (gatewayLostSince == null) {
                gatewayLostSince = Date.now();
            } else if (Date.now() - gatewayLostSince >= config.gatewayLostTimeoutMs) {
                logger.warn(`[SHARD] no shard has been READY for ${Math.round((Date.now() - gatewayLostSince) / 1000)}s — releasing ${currentShards.join(',')} so healthy peers can serve.`);
                await shardStore.recordEvent({
                    type: 'gateway_lost',
                    fromRole: identity.role,
                    reason: 'gateway_not_ready',
                    detail: { shards: [...currentShards] },
                }).catch(() => {});
                for (const id of currentShards) failTransfer(id, 'gateway_lost');
                await coordinator.release().catch(() => {});
                currentShards = [];
                setServing(false, 'gateway_lost');
                gatewayLostSince = null;
                gatewayBlockedUntil = Date.now() + Math.max(60000, config.heartbeatMs * 2);
            }
        } else if (state.shardReady > 0) {
            gatewayLostSince = null;
        }
        return state;
    }

    /**
     * One reconciliation tick: renew/claim, verify the shards we still own,
     * then make the gateway match.
     */
    async function reconcile({ target = client, full = null } = {}) {
        if (!enabled || config.isStatic || !coordinator || reconciling) return lastReconcile;
        if (Date.now() < gatewayBlockedUntil) return lastReconcile;
        reconciling = true;
        try {
            const adoption = adoptionInfo();
            const gatewayCapable = Boolean(adoption.supported);
            // `pending` means the discord.js gateway manager does not exist yet
            // (before login, or between a destroy and the next connect). It is
            // NOT a missing feature: claiming or restarting at that moment is
            // what caused the restart storm in the field.
            const gatewayPending = Boolean(adoption.pending);
            if (!gatewayCapable && !gatewayPending && !gatewayUnsupportedWarned) {
                gatewayUnsupportedWarned = true;
                logger.warn(`[SHARD] runtime shard adoption is unavailable in this discord.js build (missing: ${(adoption.missing || []).join(', ') || 'unknown'}) — the shard set is fixed until a restart. `
                    + 'Run this node with `npm start` (start-bot.js) so a restart can apply it, or see SHARD_RESTART_MODE for panel hosting.');
            }

            // Adoption was refused (unsupervised restart / repeated failures).
            // Park the shard set for the cooldown instead of re-claiming and
            // re-releasing it every tick: that loop wrote to the registry on
            // every pass and never served anything.
            if (!gatewayCapable && !gatewayPending && Date.now() < adoptionBlockedUntil) {
                const now = Date.now();
                if (now - lastRenewAt >= (config.renewIntervalMs || 0)) {
                    await coordinator.renew().catch(() => {});
                    lastRenewAt = now;
                }
                lastReconcile = {
                    ...(lastReconcile || {}),
                    shardIds: [...currentShards],
                    reason: 'adoption_blocked',
                    adoption: { supported: false, pending: false, blocked: true, blockReason: adoptionBlockReason },
                    at: now,
                };
                return lastReconcile;
            }

            // ── Cheap tick ────────────────────────────────────────────────────
            // Stable, idle fleet: renew the lease (one UPDATE) and check the
            // gateway, without re-reading both registry tables. `shouldFull`
            // forces a full plan while anything is moving or the bot is in use.
            const wantFull = typeof full === 'boolean' ? full : shouldFullReconcile();
            if (!wantFull && (gatewayCapable || gatewayPending)) {
                const now = Date.now();
                if (now - lastRenewAt >= (config.renewIntervalMs || 0)) {
                    await coordinator.renew().catch(() => {});
                    lastRenewAt = now;
                }
                await gatewayWatchdog(target);
                lastReconcile = {
                    ...(lastReconcile || {}),
                    shardIds: [...currentShards],
                    reason: 'renew_only',
                    gateway: { supported: true, ready: 0, total: currentShards.length },
                    at: Date.now(),
                };
                return lastReconcile;
            }

            // One snapshot (assignments + nodes) for BOTH verification and the
            // claim, so a full tick reads the registry twice instead of three
            // times. This is the single biggest query-volume reduction.
            const snapshot = await coordinator.loadSnapshot();

            // A DB read failure cannot grant new ownership, but it also means we
            // cannot prove we still own these shards. Keep serving through a
            // short blip; if verification stays unavailable for a whole lease,
            // drop the shards instead of risking split-brain with a peer that
            // can reach the registry.
            const verification = await coordinator.verifyOwnership(currentShards, { assignments: snapshot.assignments });
            const lost = verification.ok ? verification.lost : [];
            if (!verification.ok) {
                if (verificationFailedSince == null) verificationFailedSince = Date.now();
                const unverifiedMs = Date.now() - verificationFailedSince;
                if (unverifiedMs >= config.leaseMs) {
                    logger.error(`[SHARD] ownership unverifiable for ${Math.round(unverifiedMs / 1000)}s (${verification.error}) — dropping shards to avoid split-brain.`);
                    if (gatewayCapable) await gatewayController.apply([]).catch(() => {});
                    currentShards = [];
                    setServing(false, 'ownership_unverifiable');
                } else {
                    logger.warn(`[SHARD] ownership verification skipped (${verification.error}) — retaining last verified shards for ${Math.round((config.leaseMs - unverifiedMs) / 1000)}s.`);
                }
                return lastReconcile;
            }
            verificationFailedSince = null;

            let result;
            if (gatewayCapable) {
                result = await coordinator.claim({ snapshot, exclude: releasedShardIds() });
            } else if (gatewayPending) {
                // The client is not connected yet. Taking ownership now would
                // leave the shard assigned to this process while it has no
                // gateway to serve it — exactly the state where guilds read
                // offline on a healthy node. Keep what we already hold, renew
                // it, and let the next tick (after login) claim.
                await coordinator.renew().catch(() => {});
                result = {
                    shardIds: [...currentShards], added: [], removed: [], released: [],
                    changed: false, reason: 'client_pending',
                };
            } else {
                // This build cannot add a shard to a live client, so a claimed
                // shard only becomes serveable after a restart. Refusing to claim
                // at all was the "detected offline, never transferred" failure:
                // the dead node's shards were stranded because no survivor would
                // take ownership it could not adopt. Claim, then restart (the
                // supported lifecycle) — and release again if no restart is
                // possible, so the shards are not held by a node that cannot
                // serve them.
                const claimed = await coordinator.claim({ snapshot, exclude: releasedShardIds() }).catch(() => null);
                if (claimed && (claimed.added || []).length) {
                    logger.warn(`[SHARD-TRANSFER] ${identity.role} cannot adopt shard(s) ${claimed.added.join(',')} at runtime — `
                        + 'requesting a restart so they are applied at login.');
                    const restart = await requestRestartForAdoption('runtime_adoption_unsupported', claimed.added);
                    if (restart && restart.accepted === false) {
                        // Released, so it must also stop being PUBLISHED as owned
                        // (the dashboard's ownership fallback reads shard_ids).
                        markReleased(claimed.added, 'adoption_unsupported');
                        await coordinator.releaseShards(claimed.added).catch(() => {});
                        // Park further claims for the restart cooldown so the
                        // next ticks do not repeat claim → release → claim.
                        adoptionBlockedUntil = Date.now() + Math.max(60000, config.restartCooldownMs || 600000);
                        adoptionBlockReason = restart.reason || 'restart_refused';
                        logger.error(`[SHARD-TRANSFER] released shard(s) ${claimed.added.join(',')} again — this node cannot serve them `
                            + `(${adoptionBlockReason}); not requesting another restart for ${Math.round((adoptionBlockedUntil - Date.now()) / 1000)}s. `
                            + `${restart.action ? `Action: ${restart.action}.` : 'Another node must take them.'}`);
                        result = {
                            shardIds: [...currentShards],
                            added: [], removed: [], released: claimed.added, changed: true,
                            reason: 'adoption_unsupported_released',
                        };
                    } else {
                        result = claimed;
                    }
                } else if (claimed) {
                    result = claimed;
                } else {
                    await coordinator.renew();
                    result = {
                        shardIds: [...currentShards],
                        added: [], removed: [], released: [], changed: false,
                        reason: 'renew_only',
                    };
                }
            }
            lastFullReconcileAt = Date.now();
            lastRenewAt = lastFullReconcileAt;

            // The registry answered: record exactly what it granted, so "the
            // database moved the shard but nothing adopted it" is visible as two
            // separate facts instead of one silent failure.
            if (result.added && result.added.length) {
                for (const shardId of result.added) {
                    const failover = (result.failovers || []).find(f => Number(f.shardId) === Number(shardId));
                    const epoch = result.epochs ? result.epochs[shardId] : null;
                    pendingTransfers.set(Number(shardId), {
                        fromRole: failover ? failover.fromRole : null,
                        at: now(),
                        epoch,
                    });
                    const mode = gatewayCapable
                        ? 'adopting at runtime'
                        : (gatewayPending ? 'deferred until the client is connected' : 'restart required to apply');
                    logger.log(`[SHARD-TRANSFER] shard ${shardId} db=owned epoch=${epoch == null ? '?' : epoch}`
                        + `${failover ? ` old=${failover.fromRole} new=${identity.role} reason=${failover.reason}` : ' (preferred)'}`
                        + ` — ${mode}`);
                }
            }

            const desired = result.shardIds.filter(id => !lost.includes(id));
            if (lost.length) {
                logger.warn(`[SHARD] ownership lost for shard(s) ${lost.join(',')} — dropping them (fenced).`);
            }

            let adoptOutcome = null;
            if (gatewayCapable) {
                // A shard still inside its adoption backoff is NOT retried this
                // tick: it stays ours (the lease keeps being renewed) instead of
                // being thrown back to a peer that would fail identically.
                const at = now();
                const readyToAdopt = desired.filter((id) => {
                    const entry = adoptEntry(id);
                    return entry.nextAttemptAt <= at;
                });
                const waiting = desired.filter(id => !readyToAdopt.includes(id));
                if (waiting.length) {
                    logger.log(`[SHARD-TRANSFER] adoption backoff for shard(s) ${waiting.join(',')} — `
                        + `retrying in ${Math.max(0, Math.round((Math.min(...waiting.map(id => adoptEntry(id).nextAttemptAt)) - at) / 1000))}s (ownership retained)`);
                }
                const applied = readyToAdopt.length
                    ? await gatewayController.apply(readyToAdopt)
                    : { supported: true, added: [], pending: [], removed: [], current: gatewayController.currentIds(), desired: readyToAdopt, errors: [] };
                let actual = Array.isArray(applied.current) ? applied.current : currentShards;
                for (const shardId of applied.added || []) {
                    noteGatewayEvent('connect', shardId);
                    const entry = adoptEntry(shardId);
                    const wasRetry = entry.attempts > 0;
                    // Attempts are NOT reset here: a shard that keeps dropping back
                    // to "attached but not READY" must still exhaust its budget and
                    // be released. The counter is cleared when the shard is
                    // verified READY (completeTransfer).
                    entry.nextAttemptAt = 0;
                    entry.lastError = null;
                    const fromRole = result.failovers && result.failovers.find(f => f.shardId === shardId);
                    const readiness = (applied.pending || []).includes(shardId) ? 'connected, awaiting READY' : 'READY';
                    logger.log(`[SHARD-TRANSFER] shard ${shardId} runtime=adopted${wasRetry ? ' (after retry)' : ''}`
                        + `${fromRole ? ` old=${fromRole.fromRole} new=${identity.role}` : ''}`
                        + ` — DB assignment and gateway now agree (${readiness})`);
                }

                // ── Post-transfer readiness verification ────────────────────
                // A shard whose socket is attached but which Discord has NOT
                // marked READY is not serving its guilds. It stays a PENDING
                // transfer (never a completed one) and is re-verified on every
                // tick; if READY never arrives within SHARD_READY_TIMEOUT_MS the
                // adoption counts as a failure and is retried from scratch (and
                // eventually released to a peer) instead of sitting dark on a
                // healthy node forever.
                const verifying = [];
                const stale = [];
                // Stale shards that have exhausted the adoption budget: they are
                // released through the same path as a failed adoption.
                const staleRelease = [];
                if (typeof gatewayController.verify === 'function') {
                    for (const id of actual.filter(v => desired.includes(v))) {
                        const v = gatewayController.verify(id);
                        if (v && v.ready) {
                            completeTransfer(id, { via: 'verify' });
                            const adopt = adoptEntry(id);
                            adopt.attempts = 0;
                            adopt.nextAttemptAt = 0;
                            adopt.lastError = null;
                            continue;
                        }
                        const transfer = pendingTransfers.get(id);
                        if (!transfer) continue; // configured at login, not transferred
                        const ageMs = now() - Number(transfer.at || 0);
                        if (ageMs >= config.shardReadyTimeoutMs) stale.push(id);
                        else verifying.push(id);
                    }
                }
                for (const id of stale) {
                    const entry = adoptEntry(id);
                    entry.attempts += 1;
                    entry.lastReason = 'ready_timeout';
                    entry.lastError = 'shard attached but never READY';
                    const transfer = pendingTransfers.get(id);
                    if (transfer) {
                        transfer.attempts = entry.attempts;
                        transfer.lastReason = 'ready_timeout';
                    }
                    logger.warn(`[SHARD-TRANSFER] shard ${id} attached but not READY after `
                        + `${Math.round((now() - Number((transfer && transfer.at) || now())) / 1000)}s `
                        + `(attempt ${entry.attempts}/${config.adoptMaxFailures}) — `
                        + (entry.attempts >= config.adoptMaxFailures ? 'releasing it for a healthy peer.' : 're-adopting from scratch.'));
                    if (entry.attempts < config.adoptMaxFailures) {
                        entry.nextAttemptAt = at + adoptBackoffMs(entry.attempts);
                        // Tear the non-serving socket down so this node does not
                        // renew ownership for a shard it cannot serve.
                        await detachShard(id);
                    } else {
                        staleRelease.push(id);
                    }
                }
                if (stale.length) {
                    const nowIds = gatewayController.currentIds();
                    if (Array.isArray(nowIds)) actual = nowIds;
                }
                for (const shardId of applied.removed || []) {
                    const entry = gatewayEntry(shardId);
                    entry.connected = false;
                    entry.ready = false;
                    entry.guildCount = null;
                }
                const failed = readyToAdopt.filter(id => !actual.includes(id) && !stale.includes(id));
                const errors = (applied.errors || []).filter(Boolean);
                const toRelease = [...staleRelease];
                for (const shardId of failed) {
                    const entry = adoptEntry(shardId);
                    entry.attempts += 1;
                    const failure = errors.find(e => Number(e.shardId) === Number(shardId)) || {};
                    entry.lastReason = failure.reason || 'adopt_failed';
                    entry.lastError = failure.error || null;
                    const pending = pendingTransfers.get(shardId);
                    if (pending) {
                        pending.attempts = entry.attempts;
                        pending.lastReason = entry.lastReason;
                    }
                    if (entry.attempts >= config.adoptMaxFailures) {
                        toRelease.push(shardId);
                        entry.nextAttemptAt = 0;
                        continue;
                    }
                    entry.nextAttemptAt = at + adoptBackoffMs(entry.attempts);
                    logger.warn(`[SHARD-TRANSFER] shard ${shardId} runtime=adopt_failed `
                        + `attempt=${entry.attempts}/${config.adoptMaxFailures} reason=${entry.lastReason}`
                        + `${entry.lastError ? ` (${entry.lastError})` : ''} — keeping ownership, retry in `
                        + `${Math.round(adoptBackoffMs(entry.attempts) / 1000)}s`);
                }
                if (toRelease.length) {
                    // Only now does a peer get a chance: this node failed the same
                    // adoption repeatedly, so leaving the shard with it would keep
                    // it dark.
                    for (const id of toRelease) {
                        const entry = adoptEntry(id);
                        failTransfer(id, entry.lastReason || 'adopt_failed', { attempts: entry.attempts });
                    }
                    logger.error(`[SHARD-TRANSFER] shard(s) ${toRelease.join(',')} could not be adopted after `
                        + `${config.adoptMaxFailures} attempt(s) — releasing them so a healthy peer can serve `
                        + `(this node will not re-claim them for ${Math.round((config.releasedShardCooldownMs || 0) / 1000)}s).`);
                    markReleased(toRelease, 'adopt_failed');
                    // Stop serving them for real: destroy the sockets and drop them
                    // from the attached set, so nothing keeps publishing (or
                    // renewing) a shard this node has given up.
                    for (const id of toRelease) await detachShard(id);
                    actual = actual.filter(id => !toRelease.includes(id));
                    await coordinator.releaseShards(toRelease).catch(() => {});
                    await shardStore.recordEvent({
                        type: 'adopt_failed',
                        fromRole: identity.role,
                        reason: 'gateway_adopt_failed',
                        detail: {
                            shards: toRelease,
                            errors,
                            attempts: toRelease.map(id => adoptEntry(id).attempts),
                        },
                    }).catch(() => {});
                    for (const id of toRelease) adoptState.delete(id);
                }
                currentShards = actual.filter(id => desired.includes(id));
                adoptOutcome = {
                    attempted: readyToAdopt.length,
                    adopted: (applied.added || []).length,
                    // Attached but not yet READY: not recovered, never reported
                    // as such, retried/verified on every tick.
                    verifying,
                    backoff: waiting,
                    failed: failed.filter(id => !toRelease.includes(id)),
                    stale,
                    released: toRelease,
                    supported: applied.supported !== false,
                };
                // A shard this node owns but cannot serve, on a node that cannot
                // adopt at all (or keeps failing), needs the supported lifecycle:
                // restart so the shard set is applied at login.
                const unsupported = applied.supported === false;
                const unserved = desired.filter(id => !currentShards.includes(id));
                if (unsupported || toRelease.length) {
                    const reason = unsupported ? 'runtime_adoption_unsupported' : 'adoption_failed';
                    const pending = unserved.length ? unserved : toRelease;
                    await requestRestartForAdoption(reason, pending);
                }
            } else if (!gatewayPending) {
                // Unsupported adoption: retain ownership (the lease is renewed)
                // while the restart/handover path runs, but `runtimeSummary()`
                // reports these shards as NOT attached so nothing treats the
                // database row as proof of service.
                currentShards = desired;
                adoptOutcome = {
                    supported: false,
                    pending: false,
                    attempted: 0,
                    adopted: 0,
                    released: result.released || [],
                    reason: result.reason || 'adoption_unsupported',
                };
            } else {
                if (!currentShards.length) currentShards = [];
                adoptOutcome = {
                    supported: false,
                    pending: true,
                    attempted: 0,
                    adopted: 0,
                    released: [],
                    reason: 'client_pending',
                };
            }

            desiredShards = desired;
            clearAdoptState(currentShards);
            setServing(currentShards.length > 0, currentShards.length ? null : (lost.length ? 'ownership_lost' : 'no_shards'));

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
            const state = await gatewayWatchdog(target);

            // Decide whether the next tick may take the cheap (renew-only) path.
            // Stable means: nothing was added/removed/released, no shard was
            // lost, no failover or capacity block exists anywhere in the fleet,
            // and we own exactly the shards the plan gives us. Any of those being
            // false keeps the full plan on every tick.
            const planned = result.plan && result.plan.plan ? shardsFor(result.plan.plan, identity.role) : currentShards;
            // Only a gateway-capable node may take the cheap path: a node that
            // cannot adopt shards must keep verifying ownership on every tick so
            // a fenced shard is noticed promptly.
            // Holding MORE than the preferred share is the expected steady state
            // while a peer is down (temporary ownership), so it must not force a
            // full two-read plan on every tick — that kept the query volume of a
            // failed fleet permanently elevated. Holding FEWER shards than planned
            // still needs the fast path.
            fleetStable = gatewayCapable
                && !result.changed
                && !lost.length
                && (result.failovers || []).length === 0
                && (result.capacityExhausted || []).length === 0
                && (result.degradedTakeovers || []).length === 0
                && currentShards.length >= planned.length;

            lastReconcile = {
                ...result,
                shardIds: [...currentShards],
                lost,
                adoption: adoptOutcome,
                gateway: { supported: gatewayCapable, ready: state.shardReady, total: state.shardTotal },
                at: Date.now(),
            };
            return lastReconcile;
        } catch (err) {
            reconcileFailures += 1;
            lastReconcileError = err.message;
            lastReconcileErrorAt = Date.now();
            const diagnostics = typeof shardStore.diagnostics === 'function' ? shardStore.diagnostics() : null;
            logger.error('[SHARD] reconcile failed:', JSON.stringify({
                error: err.message,
                diagnostics,
                impact: 'no new ownership can be claimed; current verified shards are retained only within the ownership-verification lease',
            }));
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
        for (const id of currentShards) failTransfer(id, 'released');
        setServing(false, 'released');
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
        setClient,
        /** Record how/why this process may be restarted (see utils/sharding/restartSupervisor). */
        setRestartStatus(status) { restartStatus = status || null; },
        get restartStatus() { return restartStatus; },
        runtimeSummary,
        // The process registers one hook: called once per serving transition,
        // so a node that stops serving can keep itself alive and say why.
        setServingHook(fn) { servingHook = typeof fn === 'function' ? fn : null; },
        // The process registers how it can restart itself (index.js). Without a
        // hook the runtime still logs the exact manual action, never silently
        // gives up on a shard it owns.
        setRestartHook(fn) { restartHook = typeof fn === 'function' ? fn : null; },
        get pendingTransfers() {
            return [...pendingTransfers.entries()].map(([id, t]) => ({ shardId: id, ...t }));
        },
        get adoptionState() {
            return Object.fromEntries([...adoptState.entries()].map(([id, e]) => [id, { ...e }]));
        },
        get serving() { return serving; },
        get idleReason() { return serving ? null : idleReason; },
        reconcile, startLoop, stopLoop, release, releaseShards, noteShardFailure, noteShardDisconnect,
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
