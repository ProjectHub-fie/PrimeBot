'use strict';

/**
 * Ownership is not service.
 *
 * The reported fleet was:
 *
 *   Cluster 1 | Online  | 36 guilds | 31 online | 5 offline  | Degraded
 *   Cluster 2 | Online  | 34 guilds | 24 online | 10 offline | Degraded
 *   Cluster 3 | Offline |  0 guilds |  0 online |  0 offline | Offline
 *
 * A node can hold shards in `bot_shard_assignment` and serve nothing (its
 * gateway never attached them). The reverse is also possible: a guild can be
 * marked online only because a database row exists. These tests pin the
 * separation: online requires a READY gateway session, ownership alone never
 * counts, and a missing fact is UNKNOWN — never offline.
 */

const test = require('node:test');
const assert = require('node:assert');

const {
    classifyGuild,
    nodeHealth,
    buildNodeGuildReport,
} = require('../utils/sharding/guildStatus');
const { shardIdFor } = require('../utils/sharding/visibility');
const { createShardRuntime } = require('../utils/sharding/runtime');
const { MemoryShardStore } = require('../utils/sharding/coordinator');

const SILENT = { log() {}, warn() {}, error() {}, debug() {} };
const ENV = {
    SHARD_COUNT: '8',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_LEASE_MS: '90000',
    SHARD_FAILURE_TIMEOUT_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    NODE_ROLE: 'sn3',
};

function nodesMap(rows) {
    return new Map(rows.map(r => [r.role, r]));
}

test('a runtime that holds shards but attached none reports serving=false', async () => {
    const store = new MemoryShardStore({ now: () => 1_000_000 });
    // Unsupported adapter: the claim succeeds, the gateway never attaches.
    // A ready client with an EMPTY shard collection: the gateway is up and has
    // attached nothing (the real discord.js shape, where ws.shards exists).
    const client = { options: {}, ws: { shards: new Map(), _ws: {} }, isReady: () => true };
    const runtime = createShardRuntime({ env: ENV, store, logger: SILENT, client });
    runtime.setRestartHook(async () => ({ accepted: true, mode: 'launcher', delayMs: 1 }));
    // index.js publishes the supervision mode at boot, before any restart is needed.
    runtime.setRestartStatus({ requested: false, accepted: null, mode: 'launcher', restartable: true });
    await runtime.claim();

    const summary = runtime.runtimeSummary(client);
    assert.deepEqual(summary.ownedShardIds, [2, 5], 'the database says sn3 owns its slice');
    assert.deepEqual(summary.attachedShardIds, [], 'the gateway has no session for them');
    assert.equal(summary.serving, false, 'ownership alone is not serving');

    const telemetry = runtime.telemetry(client);
    assert.deepEqual(telemetry.lifecycle.ownership.ownedShardIds, [2, 5]);
    assert.equal(telemetry.lifecycle.ownership.serving, false);
    assert.equal(telemetry.lifecycle.gateway.adoption.supported, false);
    assert.equal(telemetry.lifecycle.restart.mode, 'launcher', 'the supervision mode is published with the heartbeat');
});

test('a guild on an owned-but-unserved shard is offline with an observed reason', () => {
    const guildId = '123456789012345678';
    const shardId = shardIdFor(guildId, 8);
    const nodes = nodesMap([{
        role: 'sn3',
        ageMs: 5000,
        heartbeatIntervalMs: 30000,
        serving: false,
        idleReason: 'gateway_lost',
        shardIds: [shardId],
        shardReadyIds: null,
        shardReady: null,
    }]);
    const result = classifyGuild(guildId, {
        shardCount: 8,
        nodes,
        ownerByShard: new Map([[shardId, { role: 'sn3', epoch: 1 }]]),
        failureTimeoutMs: 60000,
    });
    assert.equal(result.status, 'offline');
    assert.equal(result.reason, 'node_not_serving', 'the runtime says it has no gateway session');
});

test('a guild with a READY shard is online even if the node is idle for other shards', () => {
    const guildId = '223456789012345678';
    const shardId = shardIdFor(guildId, 8);
    const nodes = nodesMap([{
        role: 'sn1',
        ageMs: 2000,
        serving: true,
        shardIds: [shardId],
        shardReadyIds: [shardId],
        shardReady: 1,
    }]);
    const result = classifyGuild(guildId, {
        shardCount: 8,
        nodes,
        ownerByShard: new Map([[shardId, { role: 'sn1', epoch: 2 }]]),
        failureTimeoutMs: 60000,
    });
    assert.equal(result.status, 'online');
    assert.equal(result.reason, 'ready', 'online comes from the gateway READY, not the row');
});

test('a stale-but-published heartbeat is not offline when the cadence allows it', () => {
    // 30s cadence, 3 misses = 90s. 70s old is late, not dead.
    assert.equal(nodeHealth({ ageMs: 70_000, heartbeatIntervalMs: 30_000 }, { failureTimeoutMs: 45_000 }), 'stale');
    assert.equal(nodeHealth({ ageMs: 100_000, heartbeatIntervalMs: 30_000 }, { failureTimeoutMs: 45_000 }), 'offline');
    // An older row that publishes no interval keeps the previous behaviour.
    assert.equal(nodeHealth({ ageMs: 50_000 }, { failureTimeoutMs: 45_000 }), 'offline');
});

test('the dashboard row carries serving/adoption/restart so the reason is visible', () => {
    const guilds = ['323456789012345678', '423456789012345678'];
    const shardId = shardIdFor(guilds[0], 8);
    const report = buildNodeGuildReport({
        nodes: [{
            role: 'sn3',
            nodeName: 'node-c',
            ageMs: 4000,
            shardIds: [shardId],
            shardReadyIds: null,
            serving: false,
            idleReason: 'gateway_lost',
            auth: undefined,
            adoption: { supported: false, pending: false, missing: ['client.ws._ws.strategy'] },
            restart: { requested: true, accepted: false, reason: 'not_supervised' },
        }, { role: 'sn1', ageMs: 3000, shardIds: [], serving: false, idleReason: 'no_shards' }],
        assignments: [{ shardId, ownerRole: 'sn3', ownerNode: 'node-c', epoch: 3 }],
        guilds: guilds.filter(g => shardIdFor(g, 8) === shardId),
        shardCount: 8,
        failureTimeoutMs: 60000,
    });
    const sn3 = report.nodes.find(n => n.role === 'sn3');
    assert.equal(sn3.serving, false);
    assert.equal(sn3.adoption.supported, false);
    assert.equal(sn3.restart.reason, 'not_supervised');
    assert.equal(sn3.failoverStatus, 'restart_required', 'the table says a restart is needed, not "healthy"');
    assert.equal(sn3.healthReason, `idle:gateway_lost`);
    // Guild rows keep their shard id + exact reason for the per-guild audit.
    if (report.guilds.length) {
        assert.equal(report.guilds[0].shardId, shardId);
        assert.equal(report.guilds[0].reason, 'node_not_serving');
    }
});

test('missing telemetry stays UNKNOWN, so a heartbeat gap never becomes a false outage', () => {
    const guildId = '523456789012345678';
    const shardId = shardIdFor(guildId, 8);
    const result = classifyGuild(guildId, {
        shardCount: 8,
        nodes: nodesMap([{ role: 'sn2', ageMs: 5000, shardIds: [shardId], shardReadyIds: null, serving: null }]),
        ownerByShard: new Map([[shardId, { role: 'sn2', epoch: 1 }]]),
        assignedGuildCounts: new Map([['sn2', 1]]),
        failureTimeoutMs: 60000,
    });
    assert.equal(result.status, 'unknown', 'an older build publishes no readiness: unknown, not offline');
    assert.equal(result.reason, 'shard_readiness_unknown');
});
