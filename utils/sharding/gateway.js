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

const CLOSE_CODE_NORMAL = 1000;

function loadShardClass() {
    try {
        // Private path, pinned to the installed discord.js version.
        // eslint-disable-next-line global-require
        return require('discord.js/src/client/websocket/WebSocketShard');
    } catch (_) {
        return null;
    }
}

class ShardGatewayController {
    constructor({ client = null, logger = console, delayMs = 500, sleep = null } = {}) {
        this.client = client;
        this.logger = logger;
        this.delayMs = Math.max(0, Number(delayMs) || 0);
        this.sleep = sleep || (ms => new Promise(resolve => setTimeout(resolve, ms)));
        this.ShardClass = loadShardClass();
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
        const { ws, strategy } = this._layers();
        return Boolean(
            ws && strategy
            && typeof strategy.spawn === 'function'
            && strategy.shards && typeof strategy.shards.get === 'function'
            && this.ShardClass,
        );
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

    async add(shardId) {
        const { client, ws, strategy } = this._layers();
        if (!this.supports()) return { ok: false, reason: 'unsupported' };
        if (!Number.isInteger(shardId)) return { ok: false, reason: 'invalid_shard' };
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
                await strategy.spawn([shardId]);
            }
            const underlyingShard = strategy.shards.get(shardId);
            if (underlyingShard && typeof underlyingShard.connect === 'function') {
                await underlyingShard.connect();
            }
            this.logger.log(`[SHARD] Adopted shard ${shardId} at runtime (no reconnect of existing shards).`);
            return { ok: true, shardId };
        } catch (err) {
            this.logger.error(`[SHARD] Failed to adopt shard ${shardId}: ${err.message}`);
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
            return { ok: false, shardId, error: err.message };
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
        if (!this.supports()) {
            return {
                supported: false,
                added: [],
                removed: [],
                current: this.currentIds(),
                desired: want,
                reason: 'discord.js internals unavailable — a restart is required to change the shard set',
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
