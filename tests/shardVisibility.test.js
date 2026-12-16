/**
 * Shard visibility: gateway sessions, guild→shard mapping and the per-shard
 * audit that answers "why is the bot offline in THIS server?".
 *
 * The gateway tests use a fake discord.js client that mirrors the internal
 * shape discord.js v14 actually has (`client.ws.shards` + `client.ws._ws.strategy`),
 * because runtime shard adoption depends on those internals.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const { ShardGatewayController } = require('../utils/sharding/gateway');
const { shardIdFor, auditGuilds, describeGuild } = require('../utils/sharding/visibility');
const { auditShards, summarizeNodeReadiness } = require('../utils/sharding/diagnostics');
const { createShardRuntime } = require('../utils/sharding/runtime');

const SILENT = { log() {}, warn() {}, error() {} };

function fakeClient({ shardIds = [], readyIds = [], guilds = [] } = {}) {
    const shards = new Map();
    const strategyShards = new Map();
    const destroyed = [];
    for (const id of shardIds) {
        shards.set(id, { id, status: readyIds.includes(id) ? 0 : 2 });
        strategyShards.set(id, {
            id,
            connect: async () => { strategyShards.get(id).connected = true; },
            destroy: async ({ reason } = {}) => { destroyed.push({ id, reason }); },
        });
    }
    const strategy = {
        shards: strategyShards,
        spawn: async (ids) => {
            for (const id of ids) {
                strategyShards.set(id, { id, connect: async () => {}, destroy: async ({ reason } = {}) => { destroyed.push({ id, reason }); } });
            }
        },
    };
    const guildCache = new Map(guilds.map(g => [String(g.id), { id: String(g.id), shardId: g.shardId }]));
    return {
        destroyed,
        strategy,
        client: {
            ws: { shards, _ws: { strategy } },
            guilds: { cache: guildCache },
            emit() {},
        },
    };
}

// ── the root cause regression ────────────────────────────────────────────
test('runtime shard adoption is available in the installed discord.js', () => {
    const { client } = fakeClient({ shardIds: [0] });
    const controller = new ShardGatewayController({ client, logger: SILENT });

    // discord.js v14 only exports the package root, so a deep
    // `require('discord.js/src/...')` throws ERR_PACKAGE_PATH_NOT_EXPORTED.
    // Without the absolute-path resolution the controller silently reports
    // `supported: false` and a dead node's shards can never be adopted.
    assert.equal(typeof controller.ShardClass, 'function', 'WebSocketShard is resolved');
    assert.match(controller.shardClassPath, /discord\.js[\\/]src[\\/]client[\\/]websocket[\\/]WebSocketShard\.js$/);

    const diagnosis = controller.diagnose();
    assert.equal(diagnosis.supported, true);
    assert.deepEqual(diagnosis.missing, []);
});

test('adoption reports exactly what is missing instead of failing silently', async () => {
    const controller = new ShardGatewayController({ client: null, logger: SILENT });
    const diagnosis = controller.diagnose();
    assert.equal(diagnosis.supported, false);
    assert.ok(diagnosis.missing.includes('client.ws'));

    // A client whose internals changed shape is reported, not guessed at.
    const partial = new ShardGatewayController({
        client: { ws: { _ws: { strategy: { shards: new Map() } } } },
        logger: SILENT,
    });
    const partialDiagnosis = partial.diagnose();
    assert.equal(partialDiagnosis.supported, false);
    assert.ok(partialDiagnosis.missing.includes('strategy.spawn'));

    const applied = await partial.apply([0, 1]);
    assert.equal(applied.supported, false);
    assert.match(applied.reason, /restart is required/);
});

test('apply() adopts missing shards and releases the ones no longer owned', async () => {
    const fake = fakeClient({ shardIds: [0, 1], readyIds: [0, 1] });
    const controller = new ShardGatewayController({ client: fake.client, logger: SILENT, delayMs: 0 });

    const applied = await controller.apply([0, 2]);
    assert.equal(applied.supported, true);
    assert.deepEqual(applied.removed, [1], 'shard 1 is released');
    assert.deepEqual(applied.added, [2], 'shard 2 is adopted at runtime');
    assert.deepEqual(controller.currentIds(), [0, 2]);
    assert.equal(fake.client.ws.shards.get(2).status, 1, 'the discord.js wrapper is created so READY can be dispatched');
    assert.deepEqual(fake.destroyed, [{ id: 1, reason: 'shard reassigned' }]);
});

test('releasing a shard clears its guilds so jobs cannot act on them', async () => {
    const fake = fakeClient({
        shardIds: [0, 1],
        guilds: [{ id: '111', shardId: 0 }, { id: '222', shardId: 1 }],
    });
    const controller = new ShardGatewayController({ client: fake.client, logger: SILENT, delayMs: 0 });
    await controller.apply([0]);
    assert.deepEqual([...fake.client.guilds.cache.keys()], ['111']);
});

// ── guild → shard mapping ────────────────────────────────────────────────
test('guilds map to the same shard Discord uses', () => {
    // (guild_id >> 22) % 12
    const cases = [
        ['175928847299117063', 12],
        ['81384788765712384', 12],
        ['123456789012345678', 12],
    ];
    for (const [guildId, count] of cases) {
        const expected = Number((BigInt(guildId) >> 22n) % BigInt(count));
        assert.equal(shardIdFor(guildId, count), expected);
        assert.ok(shardIdFor(guildId, count) < count);
    }
    // Every guild 0..11 in a synthetic range lands inside the configured set.
    const seen = new Set();
    for (let i = 0; i < 500; i++) {
        const guildId = String(100000000000000000n + BigInt(i) * 1000000n);
        const shardId = shardIdFor(guildId, 12);
        assert.ok(shardId >= 0 && shardId < 12);
        seen.add(shardId);
    }
    assert.equal(seen.size, 12, 'all twelve shards are reachable');
    assert.equal(shardIdFor('not-a-snowflake', 12), null);
    assert.equal(shardIdFor('123', 0), null);
});

test('a guild audit separates "not observed" from "observed on the wrong shard"', () => {
    const observations = [
        { role: 'sn1', shardIds: [0, 3], guildIds: ['175928847299117063'] },
        { role: 'sn2', shardIds: [1, 4], guildIds: ['81384788765712384'] },
        { role: 'sn3', shardIds: [2, 5], guildIds: ['81384788765712384'] }, // duplicate observation
    ];
    const audit = auditGuilds({ observations, shardCount: 12, expectedGuildIds: ['999999999999999999'] });

    assert.equal(audit.totals.uniqueGuilds, 2);
    assert.equal(audit.totals.duplicateGuilds, 1, 'the guild seen by two nodes is reported');
    assert.equal(audit.totals.missingGuilds, 1, 'the expected guild that nobody reported is listed');
    assert.equal(audit.missing[0].guildId, '999999999999999999');
    assert.ok(Number.isInteger(audit.missing[0].shardId));
    assert.equal(audit.shards.length, 12, 'every configured shard is represented');
    assert.equal(audit.shards.filter(s => s.observedRoles.length > 0).length, 6);
});

test('one guild is explained with its shard, owner, node state and gateway state', () => {
    const guildId = '175928847299117063';
    const shardId = shardIdFor(guildId, 12);
    const ownersByShard = new Map([[shardId, 'sn2']]);
    const nodes = [{ role: 'sn2', ageMs: 1_000 }];

    const healthy = describeGuild(guildId, {
        shardCount: 12,
        ownersByShard,
        gatewayByShard: new Map([[shardId, { connected: true, ready: true }]]),
        nodes,
    });
    assert.equal(healthy.available, true);
    assert.equal(healthy.ownerRole, 'sn2');
    assert.equal(healthy.reason, undefined);

    const unowned = describeGuild(guildId, { shardCount: 12, ownersByShard: new Map(), gatewayByShard: new Map(), nodes });
    assert.equal(unowned.available, false);
    assert.equal(unowned.reason, 'shard_unowned');

    const offline = describeGuild(guildId, {
        shardCount: 12,
        ownersByShard,
        gatewayByShard: new Map([[shardId, { connected: true, ready: true }]]),
        nodes: [{ role: 'sn2', ageMs: 999_999 }],
    });
    assert.equal(offline.reason, 'owner_node_offline');

    const noSocket = describeGuild(guildId, {
        shardCount: 12, ownersByShard, gatewayByShard: new Map([[shardId, { connected: false, ready: false }]]), nodes,
    });
    assert.equal(noSocket.reason, 'gateway_not_connected');

    const notReady = describeGuild(guildId, {
        shardCount: 12, ownersByShard, gatewayByShard: new Map([[shardId, { connected: true, ready: false }]]), nodes,
    });
    assert.equal(notReady.reason, 'shard_not_ready');
});

// ── per-shard audit states ───────────────────────────────────────────────
test('every shard state is reported separately', () => {
    const config = { leaseMs: 60_000, failureTimeoutMs: 45_000 };
    const assignments = [
        { shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 4, ageMs: 1_000 },
        { shardId: 1, ownerRole: 'sn2', preferredRole: 'sn2', epoch: 2, ageMs: 1_000 },
        { shardId: 2, ownerRole: 'sn3', preferredRole: 'sn3', epoch: 2, ageMs: 200_000 },
        { shardId: 3, ownerRole: '', preferredRole: 'sn1', epoch: 7, ageMs: 200_000 },
        { shardId: 4, ownerRole: 'sn1', preferredRole: 'sn2', epoch: 9, ageMs: 1_000 },
    ];
    const nodes = [
        { role: 'sn1', shardIds: [0, 4], shardReady: 1, ageMs: 1_000 },
        { role: 'sn2', shardIds: [1], shardReady: 1, ageMs: 1_000 },
        { role: 'sn3', shardIds: [2], shardReady: 1, ageMs: 200_000 },
    ];
    const gateway = {
        0: { connected: true, ready: true, role: 'sn1' },
        1: { connected: true, ready: false, role: 'sn2' },
        4: { connected: false, ready: false, role: 'sn1' },
    };
    const audit = auditShards({ assignments, nodes, gateway, shardCount: 6, config });

    const byId = new Map(audit.shards.map(s => [s.shardId, s]));
    assert.equal(byId.get(0).state, 'ready');
    assert.equal(byId.get(1).state, 'connected', 'socket open but not READY');
    assert.equal(byId.get(2).state, 'owner_offline');
    assert.equal(byId.get(3).state, 'unassigned');
    assert.equal(byId.get(4).state, 'owned_not_connected', 'registry says owned, no gateway session');
    assert.equal(byId.get(5).state, 'unassigned', 'shards 0..count-1 are all represented');
    assert.equal(byId.get(4).preferredRole, 'sn2', 'a temporary assignment is visible');
    assert.equal(byId.get(4).isTemporary, true);
    assert.deepEqual(audit.unassigned, [3, 5]);
    assert.equal(audit.summary.temporary, 1);
});

test('a shard with a lapsed lease and a conflicting owner is flagged', () => {
    const config = { leaseMs: 60_000, failureTimeoutMs: 45_000 };
    const audit = auditShards({
        assignments: [
            { shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 3, ageMs: 90_000 },
            { shardId: 1, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 3, ageMs: 1_000 },
            { shardId: 1, ownerRole: 'sn3', preferredRole: 'sn3', epoch: 4, ageMs: 1_000 },
        ],
        nodes: [
            { role: 'sn1', shardIds: [0, 1], ageMs: 1_000 },
            { role: 'sn3', shardIds: [1], ageMs: 1_000 },
        ],
        gateway: { 0: { connected: true, ready: true }, 1: { connected: true, ready: true } },
        shardCount: 2,
        config,
    });
    assert.equal(audit.shards[0].state, 'lease_expired');
    assert.equal(audit.conflicts.length, 1);
    assert.equal(audit.conflicts[0].shardId, 1);
    assert.equal(audit.summary.conflicts, 1);
});

test('node readiness never claims a node is serving without a READY shard', () => {
    const nodes = [
        { role: 'sn1', shardIds: [0, 3], shardReady: 2, ageMs: 1_000 },
        { role: 'sn2', shardIds: [1, 4], shardReady: 0, ageMs: 1_000 },
        { role: 'sn3', shardIds: [2, 5], shardReady: 2, ageMs: 500_000 },
    ];
    const gateway = {
        0: { connected: true, ready: true }, 3: { connected: true, ready: true },
        1: { connected: true, ready: false }, 4: { connected: false, ready: false },
    };
    const readiness = summarizeNodeReadiness({ nodes, gateway, config: { failureTimeoutMs: 45_000 } });
    const byRole = new Map(readiness.map(r => [r.role, r]));

    assert.equal(byRole.get('sn1').serving, true);
    assert.equal(byRole.get('sn2').online, true);
    assert.equal(byRole.get('sn2').shardsReady, 0);
    assert.equal(byRole.get('sn2').serving, false, 'online but serving nothing');
    assert.equal(byRole.get('sn2').degraded, true);
    assert.equal(byRole.get('sn3').online, false);
    assert.equal(byRole.get('sn3').serving, false);
});

// ── runtime gateway telemetry ────────────────────────────────────────────
test('the runtime records READY, disconnects and reconnects per shard', () => {
    const runtime = createShardRuntime({
        env: { SHARD_COUNT: '12', SHARD_NODES: 'sn1,sn2,sn3', NODE_ROLE: 'sn1' },
        logger: SILENT,
        store: new (require('../utils/sharding/coordinator').MemoryShardStore)(),
        gateway: { supports: () => true, diagnose: () => ({ supported: true, missing: [] }), apply: async () => ({ supported: true, current: [] }) },
    });

    runtime.noteGatewayEvent('connect', 4);
    runtime.noteGatewayEvent('ready', 4, { guildCount: 12 });
    let state = runtime.gatewayDiagnostics()[4];
    assert.equal(state.connected, true);
    assert.equal(state.ready, true);
    assert.equal(state.guildCount, 12);
    assert.ok(state.lastReadyAt > 0);

    runtime.noteGatewayEvent('reconnecting', 4, { reason: 'gateway restart' });
    state = runtime.gatewayDiagnostics()[4];
    assert.equal(state.ready, false, 'a reconnecting shard is not READY');
    assert.equal(state.reconnectAttempts, 1);
    assert.equal(state.lastDisconnectReason, 'gateway restart');

    runtime.noteGatewayEvent('ready', 4, {});
    assert.equal(runtime.gatewayDiagnostics()[4].reconnectAttempts, 0, 'READY clears the reconnect counter');
});
