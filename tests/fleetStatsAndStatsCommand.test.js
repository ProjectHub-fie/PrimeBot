// Fleet-wide counts in the bot's own surfaces.
//
// `client.guilds.cache.size` is only this shard's share, so the ready log,
// presence, /about, /stats and the mention card must read the fleet total from
// utils/fleetStats.js (Discord REST `/users/@me/guilds`, cached).
//
// No network: `client.rest.get` is stubbed with a paged guild list.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

function freshFleetStats() {
    const p = require.resolve('../utils/fleetStats');
    delete require.cache[p];
    return require('../utils/fleetStats');
}

function shardedClient(pages, { shards = [1], shardCount = 3 } = {}) {
    const calls = [];
    return {
        calls,
        token: 'test-token',
        options: { shards, shardCount },
        guilds: { cache: new Map([['local-1', { memberCount: 10 }]]) },
        rest: {
            get: async (_route, opts) => {
                calls.push(String(opts?.query || ''));
                const after = opts?.query?.get?.('after') || '0';
                const page = pages[after] || [];
                return page;
            },
        },
    };
}

const guildRow = (id, members) => ({ id, approximate_member_count: members });

test('unsharded clients read the cache and never call REST', async () => {
    const { getFleetCounts } = freshFleetStats();
    const client = shardedClient({}, { shards: [0], shardCount: 1 });
    const counts = await getFleetCounts(client, { force: true });
    assert.equal(counts.guilds, 1);
    assert.equal(counts.members, 10);
    assert.equal(counts.source, 'cache');
    assert.equal(client.calls.length, 0);
});

test('a sharded client sums every page of /users/@me/guilds', async () => {
    const { getFleetCounts } = freshFleetStats();
    const fullPage = Array.from({ length: 200 }, (_, i) => guildRow(String(1000 + i), 2));
    const client = shardedClient({ 0: fullPage, 1199: [guildRow('2000', 5)] });
    const counts = await getFleetCounts(client, { force: true });
    assert.equal(counts.guilds, 201);
    assert.equal(counts.members, 200 * 2 + 5);
    assert.equal(counts.source, 'rest');
    assert.equal(client.calls.length, 2, 'paginates with the `after` cursor');
});

test('the fleet value is cached and the sync accessor never blocks', async () => {
    const { getFleetGuildCount, getFleetCounts } = freshFleetStats();
    const client = shardedClient({ 0: [guildRow('1', 1), guildRow('2', 1)] });
    await getFleetCounts(client, { force: true });
    const before = client.calls.length;
    assert.equal(getFleetGuildCount(client), 2);
    assert.equal(client.calls.length, before, 'a fresh cache issues no request');
});

test('a REST failure keeps the previous fleet value instead of reporting the shard', async () => {
    const { getFleetCounts } = freshFleetStats();
    const client = shardedClient({ 0: [guildRow('1', 1), guildRow('2', 1), guildRow('3', 1)] });
    assert.equal((await getFleetCounts(client, { force: true })).guilds, 3);
    client.rest.get = async () => { throw new Error('ECONNRESET'); };
    const after = await getFleetCounts(client, { force: true });
    assert.equal(after.guilds, 3, 'stale-but-known beats a wrong low number');
});

function stubHeartbeats(rows) {
    const seasonPath = require.resolve('../server/seasonDb');
    const previous = require.cache[seasonPath];
    const state = { queries: 0 };
    require.cache[seasonPath] = {
        id: seasonPath,
        filename: seasonPath,
        loaded: true,
        exports: { seasonPool: { query: async () => { state.queries += 1; return { rows }; } } },
    };
    state.restore = () => {
        if (previous) require.cache[seasonPath] = previous;
        else delete require.cache[seasonPath];
    };
    return state;
}

test('a sharded client falls back to the heartbeat ledger when REST fails', async () => {
    const { getFleetCounts } = freshFleetStats();
    const client = shardedClient({});
    client.rest.get = async () => { throw new Error('429'); };
    const hb = stubHeartbeats([
        { role: 'sn1', guild_count: 20, member_count: 200, active: true, age_ms: 1000, interval_ms: 30000 },
        { role: 'sn2', guild_count: 15, member_count: 150, active: true, age_ms: 2000, interval_ms: 30000 },
        { role: 'sn3', guild_count: 1, member_count: 10, active: true, age_ms: 3000, interval_ms: 30000 },
    ]);
    try {
        const counts = await getFleetCounts(client, { force: true });
        assert.equal(counts.guilds, 36, 'sn3 must see the fleet sum, not its own share');
        assert.equal(counts.members, 360);
        assert.equal(counts.source, 'heartbeat');
        assert.equal(hb.queries, 1);
    } finally {
        hb.restore();
    }
});

test('the heartbeat fallback ignores stale and inactive rows', async () => {
    const { getFleetCounts } = freshFleetStats();
    const client = shardedClient({});
    client.rest.get = async () => { throw new Error('429'); };
    const hb = stubHeartbeats([
        { role: 'sn1', guild_count: 20, member_count: 200, active: true, age_ms: 1000, interval_ms: 30000 },
        { role: 'sn2', guild_count: 15, member_count: 150, active: true, age_ms: 100000, interval_ms: 30000 },
        { role: 'sn3', guild_count: 31, member_count: 310, active: false, age_ms: 1000, interval_ms: 30000 },
    ]);
    try {
        const counts = await getFleetCounts(client, { force: true });
        assert.equal(counts.guilds, 20);
        assert.equal(counts.source, 'heartbeat');
    } finally {
        hb.restore();
    }
});

test('REST success never queries the heartbeat ledger', async () => {
    const { getFleetCounts } = freshFleetStats();
    const client = shardedClient({ 0: [guildRow('1', 1), guildRow('2', 1), guildRow('3', 1)] });
    const hb = stubHeartbeats([
        { role: 'sn1', guild_count: 999, member_count: 999, active: true, age_ms: 1, interval_ms: 30000 },
    ]);
    try {
        const counts = await getFleetCounts(client, { force: true });
        assert.equal(counts.guilds, 3);
        assert.equal(counts.source, 'rest');
        assert.equal(hb.queries, 0);
    } finally {
        hb.restore();
    }
});

test('the ready wording never presents a shard share as the fleet total', () => {
    const { describeReadyCounts } = freshFleetStats();
    const sharded = { guilds: { cache: new Map([['a', {}], ['b', {}]]) }, options: { shards: [0], shardCount: 3 } };
    const rest = describeReadyCounts(sharded, { guilds: 72, source: 'rest' });
    assert.equal(rest.total, 72);
    assert.match(rest.text, /72 servers across the fleet \(this node: 2\)/);
    assert.equal(describeReadyCounts(sharded, { guilds: 72, source: 'heartbeat' }).total, 72);
    const local = describeReadyCounts(sharded, { guilds: 2, source: 'cache' });
    assert.equal(local.total, null);
    assert.match(local.text, /2 servers on this node \(fleet total unavailable\)/);
    const whole = { guilds: { cache: new Map([['a', {}]]) }, options: { shards: [0], shardCount: 1 } };
    assert.match(describeReadyCounts(whole, { guilds: 1, source: 'cache' }).text, /Serving 1 servers\./);
});

test('the ready log uses the honest fleet wording', () => {
    const src = fs.readFileSync(path.join(ROOT, 'events/ready.js'), 'utf8');
    assert.match(src, /describeReadyCounts\(client, fleet\)/);
    assert.match(src, /fleet total unavailable/);
    assert.match(src, /getFleetCounts\(client, \{ force: true \}\)/);
});

test('every count surface uses the fleet helper', () => {
    const files = {
        'events/ready.js': [/getFleetGuildCount\(client\)/, /getFleetCounts\(client, \{ force: true \}\)/],
        'commands/about.js': [/getFleetGuildCount\(interaction\.client\)/],
        'utils/mentionReply.js': [/getFleetGuildCount\(client\)/, /getFleetMemberCount\(client\)/],
        'events/messageCreate.js': [/getFleetGuildCount\(client\)\.toLocaleString\(\)/, /getFleetMemberCount\(client\)/],
        'utils/prefixHelp.js': [/fleetGuildCount\(client\)/],
        'index.js': [/getFleetGuildCount\(client\)\} servers \| \$help/],
    };
    for (const [file, patterns] of Object.entries(files)) {
        const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
        for (const re of patterns) assert.match(src, re, `${file} must use the fleet count`);
        assert.ok(!/guilds\.cache\.size\.toLocaleString/.test(src), `${file} must not print the shard share`);
    }
});

test('$stats never renders "NaN users"', () => {
    const src = fs.readFileSync(path.join(ROOT, 'events/messageCreate.js'), 'utf8');
    assert.ok(!/reduce\(\(a, g\) => a \+ g\.memberCount, 0\)/.test(src), 'member sum must guard undefined');
    assert.match(src, /const localUsers = client\.guilds\.cache\.reduce\(\(a, g\) => a \+ \(g\.memberCount \|\| 0\), 0\);/);
});
