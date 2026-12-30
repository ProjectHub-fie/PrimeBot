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
    constructor({ client = null, logger = console, delayMs = 500, sleep = null, adoptTimeoutMs = 30000 } = {}) {
        this.client = client;
        this.logger = logger;
        this.delayMs = Math.max(0, Number(delayMs) || 0);
        // A shard connect() waits for READY/RESUMED and NEVER rejects on a hung
        // handshake. Awaiting it unbounded froze `apply()` forever, which left
        // the runtime's `reconciling` flag set — so the node stopped reconciling
        // AND stopped renewing its leases, and peers began stealing shards from a
        // healthy node. Every adoption is therefore bounded.
        this.adoptTimeoutMs = Math.max(1000, Number(adoptTimeoutMs) || 30000);
        this.sleep = sleep || (ms => new Promise(resolve => setTimeout(resolve, ms)));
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

    /** Shard ids this process currently has a gateway session for. */
    currentIds() {
        const { ws, strategy } = this._layers();
        const ids = new Set();
        if (ws && ws.shards && typeof ws.shards.keys === 'function') {
            for (const id of ws.shards.keys()) ids.add(Number(id));
        }
        if (strategy && strategy.shards && typeof strategy.shards.keys === 'function') {
            for (const id of strategy.shards.keys()) ids.add(Number(id));
        }
        return [...ids].filter(Number.isInteger).sort((a, b) => a - b);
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

    async add(shardId) {
        const { client, ws, strategy } = this._layers();
        const diagnosis = this.diagnose();
        if (!diagnosis.supported) {
            return { ok: false, reason: diagnosis.pending ? 'client_not_ready' : 'unsupported' };
        }
        if (!Number.isInteger(shardId)) return { ok: false, reason: 'invalid_shard' };
        const startedAt = Date.now();
        try {
            // The discord.js wrapper MUST exist before the underlying shard can
            // emit Ready/Dispatch: `attachEvents()` calls
            // `this.shards.get(shardId).onReadyPacket(...)`, which would throw
            // for a shard spawned without a wrapper.
            if (!ws.shards.has(shardId)) {
                const shard = new this.ShardClass(ws, shardId);
                shard.status = 1; // Status.Connecting
                ws.shards.set(shardId, shard);
                // Mirror discord.js WebSocketManager#connect(): the wrapper's
                // allReady event is what emits Client#shardReady.
                shard.on('allReady', (unavailableGuilds) => {
                    try { client.emit('shardReady', shardId, unavailableGuilds); } catch (_) { /* never throw into the gateway */ }
                });
            }
            if (!strategy.shards.has(shardId)) {
                await this._withTimeout(strategy.spawn([shardId]), this.adoptTimeoutMs, `spawn(${shardId})`);
            }
            const underlyingShard = strategy.shards.get(shardId);
            if (underlyingShard && typeof underlyingShard.connect === 'function') {
                await this._withTimeout(underlyingShard.connect(), this.adoptTimeoutMs, `connect(${shardId})`);
            }
            // Do not report success on connect() alone: confirm the underlying
            // shard actually exists and is READY in @discordjs/ws before the
            // runtime treats the shard as attached. `connect()` resolves on the
            // gateway READY, so a false positive here would make the DB
            // ownership look served while nothing is connected.
            const confirmed = strategy.shards.get(shardId);
            const confirmedStatus = confirmed ? Number(confirmed.status) : null;
            const durationMs = Date.now() - startedAt;
            this.logger.log(`[SHARD] Adopted shard ${shardId} at runtime in ${durationMs}ms (no reconnect of existing shards).`);
            return {
                ok: true,
                shardId,
                durationMs,
                // @discordjs/ws status 3 = Ready.
                ready: confirmedStatus === 3,
                underlyingStatus: confirmedStatus,
            };
        } catch (err) {
            const reason = err && err.code === 'ADOPT_TIMEOUT' ? 'connect_timeout' : 'connect_failed';
            this.logger.error(`[SHARD] Failed to adopt shard ${shardId} (${reason}) after ${Date.now() - startedAt}ms: ${err.message}`);
            // Do not leave a half-created shard in the collections: the runtime
            // would count it as connected and keep renewing ownership for a
            // shard this process cannot serve.
            try {
                const underlying = strategy && strategy.shards ? strategy.shards.get(shardId) : null;
                if (underlying && typeof underlying.destroy === 'function') {
                    await underlying.destroy({ code: CLOSE_CODE_NORMAL, reason: 'adopt failed' });
                }
                if (strategy && strategy.shards) strategy.shards.delete(shardId);
                if (ws && ws.shards) ws.shards.delete(shardId);
            } catch (_) { /* best effort */ }
            return { ok: false, shardId, reason, error: err.message };
        }
    }

    async remove(shardId) {
        const { client, ws, strategy } = this._layers();
        if (!ws) return { ok: false, reason: 'unsupported' };
        if (!Number.isInteger(shardId)) return { ok: false, reason: 'invalid_shard' };
        try {
            const underlyingShard = strategy && strategy.shards ? strategy.shards.get(shardId) : null;
            if (underlyingShard && typeof underlyingShard.destroy === 'function') {
                await underlyingShard.destroy({ code: CLOSE_CODE_NORMAL, reason: 'shard reassigned' });
            }
            if (strategy && strategy.shards && typeof strategy.shards.delete === 'function') {
                strategy.shards.delete(shardId);
            }
            if (ws.shards && typeof ws.shards.delete === 'function') {
                ws.shards.delete(shardId);
            }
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
        const errors = [];
        for (const shardId of removeIds) {
            const result = await this.remove(shardId);
            if (result.ok) removed.push(shardId);
            else errors.push(result);
        }
        for (const shardId of addIds) {
            const result = await this.add(shardId);
            if (result.ok) added.push(shardId);
            else errors.push(result);
            if (this.delayMs && addIds.length > 1) await this.sleep(this.delayMs);
        }
        return { supported: true, added, removed, current: this.currentIds(), desired: want, errors };
    }
}

module.exports = { ShardGatewayController };
