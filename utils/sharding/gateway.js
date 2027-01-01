/**
 * Runtime shard add/remove.
 *
 * discord.js v14 has no public "add a shard" API: `client.options.shards` is
 * read once when the gateway connects. Reconnecting the whole client to apply a
 * new shard set would drop every shard the node is already serving — exactly
 * what a healthy node must not do during a peer's failover.
 *
 * The gateway therefore drives the same two internal layers discord.js uses:
 *   - `client.ws._ws.strategy` (the @discordjs/ws sharding strategy) spawns and
 *     connects the underlying shard;
 *   - `client.ws.shards` gets a matching discord.js `WebSocketShard` wrapper so
 *     packet handlers, `shardReady` events and `client.ws.shards` telemetry keep
 *     working exactly as if the shard had been present at login.
 *
 * All of this is feature-detected. If a future discord.js changes the internal
 * shape, `apply()` reports `supported: false` and the runtime logs that a
 * restart is required instead of guessing — it never drops existing shards.
 */

const fs = require('fs');
const path = require('path');

const CLOSE_CODE_NORMAL = 1000;

// discord.js `Status` (the wrapper's enum): only Ready = 0 counts as serving.
const DJS_STATUS = ['ready', 'connecting', 'reconnecting', 'idle', 'nearly', 'disconnected', 'waiting_for_guilds', 'identifying', 'resuming'];
// @discordjs/ws `WebSocketShardStatus` (the underlying socket): Ready = 3.
const WS_STATUS = ['idle', 'connecting', 'resuming', 'ready'];

const DJS_READY = 0;
const WS_READY = 3;
const WS_CLOSED = new Set([4, 5]);

function djsStatusName(code) {
    const n = Number(code);
    return Object.prototype.hasOwnProperty.call(DJS_STATUS, n) ? DJS_STATUS[n] : (Number.isFinite(n) ? `status_${n}` : 'unknown');
}

function wsStatusName(code) {
    const n = Number(code);
    return Object.prototype.hasOwnProperty.call(WS_STATUS, n) ? WS_STATUS[n] : (Number.isFinite(n) ? `status_${n}` : 'unknown');
}

/**
 * discord.js v14 declares an `exports` map that exposes only the package root,
 * so `require('discord.js/src/client/websocket/WebSocketShard')` throws
 * ERR_PACKAGE_PATH_NOT_EXPORTED. Resolving the package root and requiring the
 * file by ABSOLUTE path bypasses the exports map, which is what keeps runtime
 * shard adoption working. Without this the controller reports
 * `supported: false`, the runtime can never adopt a failed peer's shards, and
 * those shards stay unserved even though every node is online.
 */
function packageRootOf(specifier) {
    const entry = require.resolve(specifier);
    let dir = path.dirname(entry);
    while (dir && dir !== path.dirname(dir)) {
        if (fs.existsSync(path.join(dir, 'package.json'))) return dir;
        dir = path.dirname(dir);
    }
    return null;
}

function resolveShardClassPath() {
    const attempts = [];
    try {
        const root = packageRootOf('discord.js');
        if (root) attempts.push(path.join(root, 'src', 'client', 'websocket', 'WebSocketShard.js'));
    } catch (err) {
        attempts.push({ error: `discord.js not resolvable: ${err.message}` });
    }
    attempts.push('discord.js/src/client/websocket/WebSocketShard');
    return attempts;
}

function loadShardClass() {
    for (const candidate of resolveShardClassPath()) {
        if (typeof candidate !== 'string') continue;
        try {
            // eslint-disable-next-line global-require, import/no-dynamic-require
            const mod = require(candidate);
            const Class = mod && mod.default ? mod.default : mod;
            if (typeof Class === 'function') return { Class, path: candidate, error: null };
        } catch (err) {
            // Try the next candidate.
        }
    }
    return {
        Class: null,
        path: null,
        error: 'WebSocketShard is not reachable in this discord.js build — runtime shard adoption is unavailable',
    };
}

class ShardGatewayController {
    constructor({ client = null, logger = console, delayMs = 500, sleep = null, adoptTimeoutMs = 30000, readyTimeoutMs = 60000 } = {}) {
        this.client = client;
        this.logger = logger;
        this.delayMs = Math.max(0, Number(delayMs) || 0);
        // A shard connect() waits for READY/RESUMED and NEVER rejects on a hung
        // handshake. Awaiting it unbounded froze `apply()` forever, which left
        // the runtime's `reconciling` flag set — so the node stopped reconciling
        // AND stopped renewing its leases, and peers began stealing shards from a
        // healthy node. Every adoption is therefore bounded.
        this.adoptTimeoutMs = Math.max(1000, Number(adoptTimeoutMs) || 30000);
        // How long an adopted shard may stay connected-but-not-READY before the
        // adoption counts as failed. discord.js marks a wrapper Ready once every
        // guild it expects has arrived (or after `waitGuildTimeout`, 15s), so a
        // shard still "waiting for guilds" well past that is not going to serve.
        this.readyTimeoutMs = Math.max(this.adoptTimeoutMs, Number(readyTimeoutMs) || 60000);
        this.sleep = sleep || (ms => new Promise(resolve => setTimeout(resolve, ms)));
        // Discord's confirmations, per shard: READY and RESUMED are the only two
        // events that prove a shard is operational.
        this.readyAt = new Map();
        this.resumedAt = new Map();
        const loaded = loadShardClass();
        this.ShardClass = loaded.Class;
        this.shardClassPath = loaded.path;
        this.loadError = loaded.error;
    }

    setClient(client) {
        this.client = client;
        return this;
    }

    _layers() {
        const client = this.client;
        const ws = client && client.ws;
        const underlying = ws && ws._ws;
        const strategy = underlying && underlying.strategy;
        return { client, ws, underlying, strategy };
    }

    /** True when the installed discord.js exposes the shard add/remove path. */
    supports() {
        return this.diagnose().supported;
    }

    /** True when the client is not connected yet, so there is nothing to attach to. */
    isPending() {
        return this.diagnose().pending;
    }

    /**
     * Why runtime adoption is (un)available. Surfaced in `/stats` so a fleet
     * that cannot adopt shards is visible instead of silently failing over into
     * nothing.
     *
     * Three states, and they must not be confused:
     *   supported   the discord.js internals exist AND the client has a live
     *               gateway manager that a shard can be attached to;
     *   pending     `client.ws` exists but `client.ws._ws` has not been created
     *               yet (before login, or between a destroy and the next
     *               connect). A shard cannot be attached right now, but that is
     *               NOT a missing feature — claiming "unsupported" here is what
     *               made a healthy node ask for a restart it could not perform;
     *   unsupported the installed build genuinely lacks the internals.
     */
    diagnose() {
        const { client, ws, underlying, strategy } = this._layers();
        const missing = [];
        if (!client) missing.push('client.ws');
        else if (!ws) missing.push('client.ws');
        // `_ws` is constructed inside WebSocketManager#connect(). Its absence
        // means "not logged in yet", never "this build cannot adopt".
        const pending = Boolean(ws) && !underlying;
        if (underlying) {
            if (!strategy) missing.push('client.ws._ws.strategy');
            else {
                if (typeof strategy.spawn !== 'function') missing.push('strategy.spawn');
                if (!(strategy.shards && typeof strategy.shards.get === 'function')) missing.push('strategy.shards');
            }
        }
        if (!this.ShardClass) missing.push(`WebSocketShard (${this.loadError || 'not found'})`);
        return {
            supported: missing.length === 0 && !pending,
            pending,
            missing,
            shardClass: this.shardClassPath || null,
        };
    }

    /** Shard ids this process currently has a live socket for. */
    currentIds() {
        const { ids, source } = this._liveSocketIds();
        if (source !== 'none') return ids;
        // No @discordjs/ws strategy (an older build, or before login): fall back
        // to the discord.js wrappers, skipping any tombstone left by a release.
        const { ws } = this._layers();
        const out = [];
        if (ws && ws.shards && typeof ws.shards.keys === 'function') {
            for (const [id, shard] of ws.shards) {
                if (!shard) continue;
                const status = Number(shard.status);
                if (status === 5 || status === 3) continue; // Disconnected / Idle
                out.push(Number(id));
            }
        }
        return out.filter(Number.isInteger).sort((a, b) => a - b);
    }

    /**
     * Live sockets, from the layer that actually owns them.
     *
     * `client.ws.shards` is the discord.js WRAPPER collection, and since this
     * controller keeps released shards in it as tombstones (deleting one makes
     * discord.js's unguarded `this.shards.get(shardId).status` throw on the next
     * packet and kill the process), the wrapper collection is not the truth
     * about which sockets exist. `strategy.shards` is.
     */
    _liveSocketIds() {
        const { strategy } = this._layers();
        if (!strategy || !strategy.shards || typeof strategy.shards.keys !== 'function') {
            return { ids: [], source: 'none' };
        }
        const ids = [];
        for (const [id, shard] of strategy.shards) {
            if (!shard) continue;
            if (WS_CLOSED.has(Number(shard.status))) continue;
            const n = Number(id);
            if (Number.isInteger(n)) ids.push(n);
        }
        return { ids: ids.sort((a, b) => a - b), source: 'strategy' };
    }

    /**
     * Is one shard attached AND READY right now?
     *
     * `ready` is Discord's own answer: the discord.js wrapper is `Ready` (it only
     * gets there after READY/RESUMED and after every guild it expects has
     * arrived), or — when no wrapper exists — the underlying socket is Ready.
     * `connected` means a socket exists but Discord has not (yet) confirmed
     * READY, which is exactly the "transferred but not serving" state.
     */
    verify(shardId) {
        const id = Number(shardId);
        const { ws, strategy } = this._layers();
        const socket = strategy && strategy.shards ? strategy.shards.get(id) : null;
        const wrapper = ws && ws.shards ? ws.shards.get(id) : null;
        const socketStatus = socket ? Number(socket.status) : null;
        const wrapperStatus = wrapper ? Number(wrapper.status) : null;
        const attached = Boolean(socket) && !WS_CLOSED.has(socketStatus);
        const ready = attached && (wrapper ? wrapperStatus === DJS_READY : socketStatus === WS_READY);
        return {
            shardId: id,
            attached,
            connected: attached,
            ready: Boolean(ready),
            socketStatus,
            socketStatusName: socket ? wsStatusName(socketStatus) : 'absent',
            wrapperStatus,
            wrapperStatusName: wrapper ? djsStatusName(wrapperStatus) : 'absent',
            ping: wrapper && Number.isFinite(Number(wrapper.ping)) && Number(wrapper.ping) >= 0 ? Number(wrapper.ping) : null,
            lastAckAt: wrapper && Number(wrapper.lastPingTimestamp) > 0 ? Number(wrapper.lastPingTimestamp) : null,
            resumedAt: this.resumedAt.get(id) || null,
            readyAt: this.readyAt.get(id) || null,
        };
    }

    /** Remember that Discord confirmed READY / RESUMED for a shard. */
    noteReady(shardId, { resumed = false } = {}) {
        const id = Number(shardId);
        if (!Number.isInteger(id)) return;
        const at = Date.now();
        this.readyAt.set(id, at);
        if (resumed) this.resumedAt.set(id, at);
    }

    /**
     * Wait until Discord confirms the shard is READY (bounded).
     *
     * `connect()` resolving is not enough: it resolves on the underlying
     * @discordjs/ws Ready, while discord.js only marks the wrapper Ready once the
     * guilds it expects have arrived. A transfer is complete only in the second
     * state, so this is the verification the runtime requires before it may
     * report a shard as recovered.
     */
    async waitForReady(shardId, timeoutMs = this.readyTimeoutMs) {
        const id = Number(shardId);
        const startedAt = Date.now();
        const deadline = startedAt + Math.max(1000, Number(timeoutMs) || 0);
        let last = this.verify(id);
        while (!last.ready) {
            if (!last.attached && Date.now() > startedAt + 500) {
                // The socket never appeared (or closed): waiting cannot help.
                return { ...last, waitedMs: Date.now() - startedAt, reason: 'not_attached' };
            }
            if (Date.now() >= deadline) {
                return { ...last, waitedMs: Date.now() - startedAt, reason: 'ready_timeout' };
            }
            // 100ms is short enough to be prompt and long enough to be free:
            // verification is in-memory and the loop is bounded by `deadline`.
            await this.sleep(Math.min(100, Math.max(1, deadline - Date.now())));
            last = this.verify(id);
        }
        return { ...last, waitedMs: Date.now() - startedAt, reason: null };
    }

    /** Per-shard diagnostics for the heartbeat/status surfaces. */
    shardDiagnostics() {
        const { strategy, ws } = this._layers();
        const ids = new Set([...this.currentIds(), ...this.readyAt.keys()]);
        const shards = [...ids].sort((a, b) => a - b).map(id => this.verify(id));
        return {
            supported: this.supports(),
            connected: shards.filter(s => s.attached).length,
            ready: shards.filter(s => s.ready).length,
            resumed: shards.filter(s => s.resumedAt != null && s.ready).length,
            shards,
            strategyShards: strategy && strategy.shards ? strategy.shards.size : null,
            wrappers: ws && ws.shards ? ws.shards.size : null,
        };
    }

    /** Resolve with `promise`, or reject after `ms` — never hang a reconcile. */
    _withTimeout(promise, ms, label) {
        let timer = null;
        const timeout = new Promise((_, reject) => {
            timer = setTimeout(() => {
                const err = new Error(`${label} timed out after ${ms}ms`);
                err.code = 'ADOPT_TIMEOUT';
                reject(err);
            }, ms);
            if (timer && typeof timer.unref === 'function') timer.unref();
        });
        return Promise.race([promise, timeout]).finally(() => {
            if (timer) clearTimeout(timer);
        });
    }

    /**
     * The discord.js wrapper for `shardId`, created on demand.
     *
     * It MUST exist before the underlying socket can emit Ready/Dispatch:
     * discord.js's `attachEvents()` does `this.shards.get(shardId).onReadyPacket(...)`
     * and reads `.status` unguarded, so a missing wrapper throws inside the
     * gateway event handler and takes the process down. For the same reason a
     * released shard's wrapper is kept as a tombstone instead of being deleted.
     */
    _ensureWrapper(shardId) {
        const { client, ws } = this._layers();
        if (!ws || !ws.shards) return null;
        let wrapper = ws.shards.get(shardId);
        if (wrapper) return wrapper;
        const shard = new this.ShardClass(ws, shardId);
        shard.status = 1; // Status.Connecting
        ws.shards.set(shardId, shard);
        // Mirror discord.js WebSocketManager#connect(): the wrapper's allReady
        // event is what emits Client#shardReady.
        shard.on('allReady', (unavailableGuilds) => {
            this.noteReady(shardId);
            try { client.emit('shardReady', shardId, unavailableGuilds); } catch (_) { /* never throw into the gateway */ }
        });
        return shard;
    }

    /**
     * Drop a shard's socket without deleting its wrapper.
     *
     * A wrapper left behind with status Disconnected is inert for every reader
     * (it can never be counted READY) and it keeps discord.js's packet handlers
     * safe while the socket's last events drain.
     */
    async _teardownSocket(shardId, reason = 'shard released') {
        const { strategy, ws } = this._layers();
        const socket = strategy && strategy.shards ? strategy.shards.get(shardId) : null;
        if (socket && typeof socket.destroy === 'function') {
            try {
                await this._withTimeout(socket.destroy({ code: CLOSE_CODE_NORMAL, reason }), 5000, `destroy(${shardId})`);
            } catch (_) { /* already gone */ }
        }
        if (strategy && strategy.shards && typeof strategy.shards.delete === 'function') {
            strategy.shards.delete(shardId);
        }
        const wrapper = ws && ws.shards ? ws.shards.get(shardId) : null;
        if (wrapper) {
            // 5 = Status.Disconnected
            wrapper.status = 5;
            try { wrapper.sessionInfo = null; } catch (_) { /* optional */ }
        }
        this.readyAt.delete(Number(shardId));
        this.resumedAt.delete(Number(shardId));
    }

    async add(shardId) {
        const { client, ws, strategy } = this._layers();
        const diagnosis = this.diagnose();
        if (!diagnosis.supported) {
            return { ok: false, reason: diagnosis.pending ? 'client_not_ready' : 'unsupported' };
        }
        if (!Number.isInteger(shardId)) return { ok: false, reason: 'invalid_shard' };
        const startedAt = Date.now();
        try {
            this._ensureWrapper(shardId);
            if (!strategy.shards.has(shardId)) {
                await this._withTimeout(strategy.spawn([shardId]), this.adoptTimeoutMs, `spawn(${shardId})`);
            }
            const underlyingShard = strategy.shards.get(shardId);
            if (underlyingShard && typeof underlyingShard.connect === 'function') {
                await this._withTimeout(underlyingShard.connect(), this.adoptTimeoutMs, `connect(${shardId})`);
            }
            // `connect()` resolving proves the SOCKET is up. READY is a separate
            // fact (discord.js only marks the wrapper Ready once every guild it
            // expects has arrived), so it is reported separately: `ok` = the
            // socket is attached, `ready` = Discord confirmed it is serving. The
            // runtime must not treat a transfer as complete on `ok` alone, and
            // it must not block this reconcile loop waiting for READY either
            // (`apply()` would stall lease renewal and lose ownership).
            const verification = this.verify(shardId);
            const durationMs = Date.now() - startedAt;
            if (verification.ready) this.noteReady(shardId);
            this.logger.log(`[SHARD] Adopted shard ${shardId} at runtime in ${durationMs}ms `
                + `(socket=${verification.socketStatusName}${verification.ready ? ', READY confirmed' : ', awaiting READY'}; existing shards untouched).`);
            return { ok: true, shardId, durationMs, ready: Boolean(verification.ready), ...verification };
        } catch (err) {
            const reason = err && err.code === 'ADOPT_TIMEOUT' ? 'connect_timeout' : 'connect_failed';
            this.logger.error(`[SHARD] Failed to adopt shard ${shardId} (${reason}) after ${Date.now() - startedAt}ms: ${err.message}`);
            // Do not leave a live socket behind: the runtime would renew
            // ownership for a shard this process cannot serve. The WRAPPER stays
            // (tombstone) so discord.js can never dereference a deleted one.
            await this._teardownSocket(shardId, `adopt failed (${reason})`).catch(() => {});
            return { ok: false, shardId, reason, error: err.message };
        }
    }

    async remove(shardId) {
        const { client } = this._layers();
        if (!this._layers().ws) return { ok: false, reason: 'unsupported' };
        if (!Number.isInteger(shardId)) return { ok: false, reason: 'invalid_shard' };
        try {
            await this._teardownSocket(shardId, 'shard reassigned');
            // The guild cache for a shard we no longer serve is stale. Leaving
            // it would let background jobs act on guilds this node does not own.
            if (client && client.guilds && client.guilds.cache) {
                for (const [guildId, guild] of client.guilds.cache) {
                    if (guild && Number(guild.shardId) === shardId) client.guilds.cache.delete(guildId);
                }
            }
            this.logger.log(`[SHARD] Released shard ${shardId} at runtime (ownership handed over).`);
            return { ok: true, shardId };
        } catch (err) {
            this.logger.error(`[SHARD] Failed to release shard ${shardId}: ${err.message}`);
            return { ok: false, shardId, error: err.message };
        }
    }

    /**
     * Make the gateway match `desired`.
     *
     * Removals happen first (release capacity before opening new sessions),
     * then additions are paced by `delayMs` so a failover never bursts the
     * Gateway Identify rate limit.
     */
    async apply(desired = []) {
        const want = [...new Set(desired.map(Number).filter(Number.isInteger))].sort((a, b) => a - b);
        const diagnosis = this.diagnose();
        if (!diagnosis.supported) {
            return {
                supported: false,
                pending: diagnosis.pending,
                added: [],
                removed: [],
                deferred: diagnosis.pending ? want : [],
                current: this.currentIds(),
                desired: want,
                missing: diagnosis.missing,
                reason: diagnosis.pending
                    ? 'client is not connected yet — the shard set will be applied after login'
                    : 'discord.js internals unavailable — a restart is required to change the shard set',
            };
        }
        const current = this.currentIds();
        const removeIds = current.filter(id => !want.includes(id));
        const addIds = want.filter(id => !current.includes(id));
        const removed = [];
        const added = [];
        const pending = [];
        const errors = [];
        for (const shardId of removeIds) {
            const result = await this.remove(shardId);
            if (result.ok) removed.push(shardId);
            else errors.push(result);
        }
        for (const shardId of addIds) {
            const result = await this.add(shardId);
            if (result.ok) {
                added.push(shardId);
                // Attached but Discord has not confirmed READY yet: the shard is
                // NOT recovered, and its guilds stay offline until it is.
                if (!result.ready) pending.push(shardId);
            } else {
                errors.push(result);
            }
            if (this.delayMs && addIds.length > 1) await this.sleep(this.delayMs);
        }
        return {
            supported: true, added, pending, removed,
            current: this.currentIds(), desired: want, errors,
        };
    }
}

module.exports = { ShardGatewayController };
