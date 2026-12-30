'use strict';

/**
 * Runtime shard adoption must actually be AVAILABLE in production.
 *
 * The production logs read:
 *
 *   [SHARD-TRANSFER] sn3 cannot adopt shard(s) 2 at runtime — requesting a restart ...
 *   [SHARD] runtime shard adoption is unavailable in this discord.js build — the shard set is fixed until a restart.
 *
 * The installed build is discord.js 14.x, which DOES expose the shard
 * add/remove path. The runtime was created at the top of index.js — before
 * `new Client()` existed — so the gateway controller held `client: null` and
 * `supports()` could only answer false. These tests pin:
 *
 *   - a runtime created without a client reports unsupported (the bug),
 *   - `setClient()` / `applyToClient()` wire the real client (the fix),
 *   - index.js calls `setClient` right after creating the client,
 *   - a claimed shard is adopted at runtime and only reported as attached/READY
 *     once the gateway confirms it,
 *   - a merely PENDING client (not logged in yet) never triggers a restart.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const { createShardRuntime } = require('../utils/sharding/runtime');
const { MemoryShardStore } = require('../utils/sharding/coordinator');
const { ShardGatewayController } = require('../utils/sharding/gateway');

const SILENT = { log() {}, warn() {}, error() {}, debug() {} };
const BASE_ENV = {
    SHARD_COUNT: '8',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_LEASE_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    SHARD_FAILURE_TIMEOUT_MS: '90000',
    SHARD_ADOPT_TIMEOUT_MS: '5000',
};

/** A client shape that mirrors the discord.js internals the controller uses. */
function fakeDiscordClient({ withGatewayManager = true } = {}) {
    const strategy = {
        shards: new Map(),
        async spawn(ids) {
            for (const id of ids) {
                if (!this.shards.has(id)) {
                    this.shards.set(id, {
                        id,
                        status: 3, // @discordjs/ws status 3 = Ready
                        async connect() {},
                        async destroy() { this.destroyed = true; },
                    });
                }
            }
        },
    };
    const ws = { shards: new Map() };
    if (withGatewayManager) ws._ws = { strategy };
    return {
        options: {},
        ws,
        isReady: () => true,
        _strategy: strategy,
    };
}

function harness({ role = 'sn2', client = null, env = {} } = {}) {
    const store = new MemoryShardStore({ now: () => 1_000_000 });
    const runtime = createShardRuntime({
        env: { ...BASE_ENV, NODE_ROLE: role, ...env },
        store,
        logger: SILENT,
        client,
    });
    return { runtime, store };
}

test('the production wiring bug: a runtime created without a client cannot adopt', () => {
    const { runtime } = harness({ client: null });
    assert.equal(runtime.gatewaySupported, false);
    const diagnosis = runtime.gatewayDiagnosis;
    assert.equal(diagnosis.supported, false);
    assert.ok(diagnosis.missing.includes('client.ws'), 'says the client is missing, not that discord.js is');
});

test('setClient wires the real client and makes runtime adoption available', () => {
    const { runtime } = harness({ client: null });
    const client = fakeDiscordClient();
    runtime.setClient(client);
    assert.equal(runtime.gatewaySupported, true, 'discord.js 14 exposes the internals — adoption is supported');
    assert.equal(runtime.gatewayDiagnosis.pending, false);
    assert.deepEqual(runtime.gatewayDiagnosis.missing, []);
});

test('applyToClient also wires the client (defensive, so a claim cannot run blind)', async () => {
    const { runtime } = harness({ client: null });
    const client = fakeDiscordClient();
    await runtime.claim();
    runtime.applyToClient(client);
    assert.equal(runtime.gatewaySupported, true);
    assert.deepEqual(client.options.shards, [1, 4, 7], 'the preferred sn2 slice from the 8-shard plan');
});

test('index.js gives the runtime its client right after creating it', () => {
    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    const clientCreation = src.indexOf('const client = new Client(');
    const wiring = src.indexOf('shardRuntime.setClient(client)');
    assert.ok(clientCreation > 0, 'the client is created');
    assert.ok(wiring > clientCreation, 'setClient runs AFTER new Client()');
    assert.ok(src.indexOf('shardRuntime.setClient(client)') < src.indexOf("await shardRuntime.claim()"),
        'the client is wired before the first claim/login');
});

test('a claimed shard is adopted at runtime and only counts as attached once READY', async () => {
    const client = fakeDiscordClient();
    const { runtime, store } = harness({ role: 'sn2', client });
    // sn1 is dead: no rows, no heartbeat. sn2's preferred shards are free.
    const claimed = await runtime.claim();
    assert.deepEqual(claimed.shardIds, [1, 4, 7]);

    const result = await runtime.reconcile({ target: client, full: true });
    assert.equal(result.adoption.supported, true, 'adoption ran through the real gateway controller');
    assert.deepEqual(result.adoption.adopted, 3, 'all three shards were attached');
    assert.deepEqual([...result.shardIds].sort((a, b) => a - b), [1, 4, 7]);

    // The wrapper exists but is still Connecting: attached, not READY.
    let telemetry = runtime.telemetry(client);
    assert.deepEqual(telemetry.lifecycle.gateway.attachedShardIds, [1, 4, 7]);
    assert.deepEqual(telemetry.lifecycle.gateway.readyShardIds, [], 'no READY before Discord confirms');
    assert.equal(telemetry.lifecycle.ownership.serving, true, 'an attached gateway session is serving');

    // Discord sends READY for shard 4.
    client.ws.shards.get(4).status = 0;
    runtime.noteGatewayEvent('ready', 4, { guildCount: 3 });
    telemetry = runtime.telemetry(client);
    assert.deepEqual(telemetry.lifecycle.gateway.readyShardIds, [4], 'READY comes from the gateway, not the DB');
    assert.equal(runtime.pendingTransfers.length, 0, 'a transfer completes on READY');

    // Database ownership and the runtime agree, and the heartbeat carries it.
    const rows = (await store.listAssignments()).filter(r => r.ownerRole === 'sn2');
    assert.deepEqual(rows.map(r => r.shardId).sort((a, b) => a - b), [1, 4, 7]);
});

test('a pending client (not logged in yet) defers adoption instead of requesting a restart', async () => {
    const client = fakeDiscordClient({ withGatewayManager: false });
    const { runtime, store } = harness({ role: 'sn3', client, env: { SHARD_RESTART_COOLDOWN_MS: '60000' } });
    const restarts = [];
    runtime.setRestartHook(async (detail) => { restarts.push(detail); return { accepted: true, mode: 'launcher' }; });
    runtime.setClient(client);

    const result = await runtime.reconcile({ target: client, full: true });
    assert.equal(result.reason, 'client_pending', 'nothing is claimed while the client has no gateway manager');
    assert.deepEqual(restarts, [], 'a pending client is not a broken build — no restart, no storm');
    assert.deepEqual((await store.listAssignments()), [], 'no ownership is taken while it cannot be served');
});

test('the real gateway controller refuses a shard it cannot confirm', async () => {
    const client = fakeDiscordClient();
    const controller = new ShardGatewayController({ client, logger: SILENT, delayMs: 0, adoptTimeoutMs: 2000 });
    assert.equal(controller.supports(), true);
    // Remove the underlying shard after connect() resolves: adoption must not
    // report success on a shard that is not actually there.
    const originalSpawn = client._strategy.spawn.bind(client._strategy);
    client._strategy.spawn = async (ids) => {
        await originalSpawn(ids);
        for (const shard of client._strategy.shards.values()) delete shard.status;
    };
    const result = await controller.add(2);
    assert.equal(result.ok, true);
    assert.equal(result.ready, false, 'no @discordjs/ws Ready status means not confirmed READY');
});
