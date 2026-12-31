'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const { ShardGatewayController } = require('../utils/sharding/gateway');

function makeHarness() {
    const events = [];
    const wrappers = new Map();
    const underlying = new Map();
    let wrapperExistedBeforeSpawn = null;

    class FakeShard {
        constructor(manager, id) {
            this.manager = manager;
            this.id = id;
            this.status = 0;
            this.listeners = new Map();
        }
        on(event, fn) { this.listeners.set(event, fn); return this; }
        emit(event, ...args) { const fn = this.listeners.get(event); if (fn) fn(...args); }
    }

    const strategy = {
        shards: underlying,
        async spawn(ids) {
            wrapperExistedBeforeSpawn = ids.every(id => wrappers.has(id));
            for (const id of ids) {
                underlying.set(id, {
                    id,
                    connected: false,
                    async connect() { this.connected = true; },
                    async destroy() { this.destroyed = true; },
                });
            }
        },
    };
    const ws = { shards: wrappers, _ws: { strategy } };
    const client = {
        ws,
        guilds: { cache: new Map() },
        emit: (...args) => events.push(args),
    };
    const controller = new ShardGatewayController({ client, logger: { log() {}, warn() {}, error() {} }, delayMs: 0 });
    controller.ShardClass = FakeShard;
    return { controller, client, wrappers, underlying, strategy, events, get wrapperExistedBeforeSpawn() { return wrapperExistedBeforeSpawn; } };
}

test('adopts a shard: wrapper exists before spawn, then connects', async () => {
    const h = makeHarness();
    assert.equal(h.controller.supports(), true);
    const result = await h.controller.add(2);
    assert.equal(result.ok, true);
    assert.equal(h.wrapperExistedBeforeSpawn, true, 'discord.js wrapper must exist before Ready/Dispatch');
    assert.ok(h.wrappers.has(2));
    assert.equal(h.underlying.get(2).connected, true);
    assert.deepEqual(h.controller.currentIds(), [2]);
});

test('does not spawn twice and applies add/remove to match the desired set', async () => {
    const h = makeHarness();
    const first = await h.controller.apply([0, 1]);
    assert.equal(first.supported, true);
    assert.deepEqual(first.added, [0, 1]);
    assert.deepEqual(first.current, [0, 1]);

    const shard0 = h.underlying.get(0);
    const second = await h.controller.apply([1]);
    assert.deepEqual(second.removed, [0]);
    assert.deepEqual(second.added, []);
    assert.deepEqual(second.current, [1]);
    assert.equal(shard0.destroyed, true);
    // The discord.js wrapper stays behind as a tombstone: discord.js's packet
    // handlers dereference `this.shards.get(shardId)` WITHOUT a guard, so
    // deleting the wrapper while the socket's last events drain throws inside
    // the gateway handler and kills the process. A tombstone can never be
    // counted as attached or READY.
    assert.equal(h.wrappers.has(0), true, 'wrapper kept as a tombstone');
    assert.equal(h.wrappers.get(0).status, 5, 'tombstone is Status.Disconnected');
    assert.deepEqual(h.controller.currentIds(), [1], 'tombstone is not a live socket');
    assert.equal(h.controller.verify(0).attached, false);
});

test('removing a shard drops its cached guilds so jobs cannot act off-shard', async () => {
    const h = makeHarness();
    await h.controller.apply([0]);
    h.client.guilds.cache.set('111', { id: '111', shardId: 0 });
    h.client.guilds.cache.set('222', { id: '222', shardId: 1 });
    await h.controller.apply([]);
    assert.equal(h.client.guilds.cache.has('111'), false);
    assert.equal(h.client.guilds.cache.has('222'), true);
});

test('a failed adoption is cleaned up instead of reported as connected', async () => {
    const h = makeHarness();
    h.strategy.spawn = async ids => {
        for (const id of ids) {
            h.underlying.set(id, {
                id,
                async connect() { throw new Error('identify failed'); },
                async destroy() { this.destroyed = true; },
            });
        }
    };
    const result = await h.controller.add(4);
    assert.equal(result.ok, false);
    assert.match(result.error, /identify failed/);
    assert.equal(h.underlying.has(4), false, 'failed shard is not left in the strategy collection');
    assert.deepEqual(h.controller.currentIds(), [], 'failed shard is not reported attached');
    assert.equal(h.controller.verify(4).attached, false);
    assert.equal(h.wrappers.has(4), true, 'tombstone keeps discord.js packet handlers safe');
    assert.equal(h.wrappers.get(4).status, 5);
});

test('reports unsupported instead of guessing when internals are missing', async () => {
    const controller = new ShardGatewayController({ client: { ws: {} }, logger: { log() {}, warn() {}, error() {} } });
    assert.equal(controller.supports(), false);
    const result = await controller.apply([0]);
    assert.equal(result.supported, false);
    assert.deepEqual(result.current, []);
});
