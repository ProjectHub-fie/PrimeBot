'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const ROOT = require('node:path').join(__dirname, '..');
const NODE_FAILOVER = require.resolve('../utils/nodeFailover');
const MESSAGE_CREATE = require.resolve('../events/messageCreate');

function makeCache(entries = []) {
    const cache = new Map(entries);
    cache.reduce = (fn, initial) => {
        let acc = initial;
        for (const value of cache.values()) acc = fn(acc, value);
        return acc;
    };
    return cache;
}

function baseClient(overrides = {}) {
    return {
        user: {
            id: 'bot', username: 'PrimeBot', tag: 'PrimeBot#0001',
            displayAvatarURL: () => 'https://cdn.discordapp.com/embed/avatars/0.png',
        },
        guilds: { cache: makeCache([['1', { id: '1', memberCount: 10 }]]) },
        channels: { cache: new Map() },
        commands: new Map([['ping', {}], ['ses', {}], ['stats', {}]]),
        ws: { ping: 42 },
        serverSettingsManager: { getGuildPrefix: () => '$' },
        ...overrides,
    };
}

function baseMessage(content, overrides = {}) {
    const replies = [];
    const edits = [];
    return {
        replies, edits,
        message: {
            content,
            guild: { id: '1' },
            channel: {
                id: 'c1',
                send: async () => ({
                    createdTimestamp: Date.now(),
                    edit: async (payload) => { edits.push(payload); return payload; },
                    delete: async () => {},
                }),
            },
            member: { permissions: { has: () => true } },
            author: {
                id: 'u1', tag: 'u#0001', bot: false,
                displayAvatarURL: () => 'https://cdn.discordapp.com/embed/avatars/1.png',
            },
            mentions: { has: () => false, channels: { first: () => null } },
            createdTimestamp: Date.now() - 5,
            reply: async (payload) => { replies.push(payload); return { delete: async () => {} }; },
            ...overrides,
        },
    };
}

async function runWithNodeFailover(stub, content, client, messageOverrides = {}) {
    const previous = require.cache[NODE_FAILOVER];
    require.cache[NODE_FAILOVER] = {
        id: NODE_FAILOVER, filename: NODE_FAILOVER, loaded: true,
        exports: stub,
    };
    delete require.cache[MESSAGE_CREATE];
    global.botActive = true;
    try {
        const mc = require(MESSAGE_CREATE);
        const { message, replies, edits } = baseMessage(content, messageOverrides);
        await mc.execute(message, client);
        return { replies, edits };
    } finally {
        delete require.cache[MESSAGE_CREATE];
        if (previous) require.cache[NODE_FAILOVER] = previous;
        else delete require.cache[NODE_FAILOVER];
    }
}

const ASSIGNMENTS = Array.from({ length: 12 }, (_, shardId) => ({
    shardId,
    ownerRole: `sn${(shardId % 3) + 1}`,
    preferredRole: `sn${(shardId % 3) + 1}`,
    epoch: 2,
    assignmentReason: 'preferred',
    ageMs: 1000,
}));

function activeActiveStub() {
    const row = (role, shardIds) => ({
        role,
        node_name: 'CloudeWave',
        age_ms: 10_000,
        shard_ids: shardIds,
        shard_ready: shardIds.length,
        shard_total: shardIds.length,
        guild_count: 20,
        cpu_pct: 10,
        ram_mb: 256,
        max_shards: 8,
    });
    return {
        getStatus: async (role) => ({
            sn1: row('sn1', [0, 3, 6, 9]),
            sn2: row('sn2', [1, 4, 7, 10]),
            sn3: row('sn3', [2, 5, 8, 11]),
        })[role] || null,
        getShardAssignments: async () => ASSIGNMENTS,
        getShardEvents: async () => [],
    };
}

const SHARD_RUNTIME = {
    config: { shardCount: 12, staleAfterMs: 90_000 },
    identity: { role: 'sn2', nodeName: 'CloudeWave' },
    shardIds: [1, 4, 7, 10],
};

test('$ping shows active-active cluster ownership, not the legacy lease', async () => {
    const client = baseClient({ shardRuntime: SHARD_RUNTIME });
    const { edits } = await runWithNodeFailover(activeActiveStub(), '$ping', client);
    assert.equal(edits.length, 1, 'ping edits its loading message');
    const embed = edits[0].embeds[0].toJSON();
    const fields = Object.fromEntries(embed.fields.map((f) => [f.name, f.value]));

    assert.ok(fields['🛰️ Shard Clusters'], 'cluster field exists');
    assert.match(fields['🛰️ Shard Clusters'], /Cluster 1/);
    assert.match(fields['🛰️ Shard Clusters'], /sn1/);
    assert.match(fields['🛰️ Shard Clusters'], /0, 3, 6, 9/);
    assert.match(fields['🛰️ Shard Clusters'], /Active/);
    assert.match(fields['🧵 Shard Summary'], /12\/12.*assigned/);
    assert.match(fields['🧵 Shard Summary'], /3\*\* active cluster/);
    assert.match(fields['🧵 Shard Summary'], /0.*temporary/);
    assert.ok(!fields['🖥️ Failover Nodes'], 'legacy failover field is gone');
});

test('$ping marks a dead cluster offline and shows temporary ownership', async () => {
    const stub = activeActiveStub();
    const normal = stub.getStatus;
    stub.getStatus = async (role) => {
        if (role === 'sn3') return { role, node_name: 'CloudeWave', age_ms: 200_000, active: false, shard_ids: [], shard_ready: 0, shard_total: 0 };
        const row = await normal(role);
        if (role === 'sn1') return { ...row, shard_ids: [0, 2, 3, 6, 8, 9], shard_ready: 6, shard_total: 6 };
        if (role === 'sn2') return { ...row, shard_ids: [1, 4, 5, 7, 10, 11], shard_ready: 6, shard_total: 6 };
        return row;
    };
    // sn3's shards are temporarily covered by sn1/sn2.
    const moved = ASSIGNMENTS.map((row) => row.shardId >= 2 && row.shardId % 3 === 2
        ? { ...row, ownerRole: row.shardId % 2 === 0 ? 'sn1' : 'sn2', assignmentReason: 'failover' }
        : row);
    stub.getShardAssignments = async () => moved;
    const client = baseClient({ shardRuntime: SHARD_RUNTIME });
    const { edits } = await runWithNodeFailover(stub, '$ping', client);
    const embed = edits[0].embeds[0].toJSON();
    const fields = Object.fromEntries(embed.fields.map((f) => [f.name, f.value]));
    assert.match(fields['🛰️ Shard Clusters'], /Cluster 3.*Offline/s);
    assert.match(fields['🧵 Shard Summary'], /4\*\* temporary/);
});

test('$ses shows the cluster hosting this guild and its shard ping', async () => {
    const shardId = 1;
    const guildId = String((BigInt(shardId) << 22n) | 123n);
    const client = baseClient({
        shardRuntime: SHARD_RUNTIME,
        ws: { ping: 99, shards: new Map([[shardId, { id: shardId, ping: 37 }]]) },
    });
    const { replies } = await runWithNodeFailover(activeActiveStub(), '$ses', client, { guild: { id: guildId } });
    assert.equal(replies.length, 1);
    const embed = replies[0].embeds[0].toJSON();
    const fields = Object.fromEntries(embed.fields.map((f) => [f.name, f.value]));
    assert.match(fields.Node, /Cluster 2 \(sn2\)/);
    assert.match(fields.Node, /CloudeWave/);
    assert.equal(fields.Shard, '1 / 12');
    assert.equal(fields.Ping, '37ms', 'uses the guild shard ping, not the process-wide ping');
});

test('$stats omits all cluster/node details', async () => {
    const client = baseClient();
    const { replies } = await runWithNodeFailover(activeActiveStub(), '$stats', client);
    assert.equal(replies.length, 1);
    const embed = replies[0].embeds[0].toJSON();
    const names = embed.fields.map((f) => f.name);
    assert.ok(!names.some((n) => /Cluster|Shard|Failover/i.test(n)), `unexpected node field: ${names.join(', ')}`);
    const text = embed.fields.map((f) => f.value).join('\n');
    assert.doesNotMatch(text, /\bsn[123]\b/);
    assert.doesNotMatch(text, /Cluster [123]/);
    assert.doesNotMatch(text, /temporary/i);
});
