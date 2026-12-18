/**
 * Regression tests for the "guild shows online in Discord but offline in the
 * dashboard" bug, plus the failover timing that decides when a failed node's
 * guilds move.
 *
 * Three layers are covered:
 *   1. the pure guild classifier (shard ownership + READY, never node health
 *      alone),
 *   2. the effective timing derived from the real config,
 *   3. the dashboard REST helpers + HTTP routes (a transient 429/5xx is UNKNOWN,
 *      never "the bot is not in this server").
 */

const { test } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const path = require('node:path');
const Module = require('module');

const { shardIdFor } = require('../utils/sharding/visibility');
const {
    classifyGuild, classifyGuilds, buildNodeGuildReport, nodeHealth,
    shardReadiness, timingSummary, guildCacheComplete,
} = require('../utils/sharding/guildStatus');
const { toShardIdArray } = require('../dashboard/db');
const { resolveShardConfig } = require('../utils/sharding/config');

const SHARDS = 12;

/** Find a guild id whose shard is `target` (Discord's own mapping). */
function guildForShard(target) {
    // Discord's shard changes once per 2^22 guild ids, so step by that stride.
    for (let i = 0; i < 100000; i++) {
        const id = String(100000000000000000n + BigInt(i) * 4194304n);
        if (shardIdFor(id, SHARDS) === target) return id;
    }
    throw new Error(`no guild found for shard ${target}`);
}

function nodesFixture() {
    return [
        {
            role: 'sn1', nodeName: 'CloudeWave', ageMs: 5000, processHealth: 'healthy',
            shardIds: [0], shardReadyIds: [0], shardReady: 1, shardTotal: 1,
            stableSinceAgeMs: 120000, guildCount: 21,
        },
        {
            role: 'sn2', nodeName: 'CloudeWave', ageMs: 5000, processHealth: 'healthy',
            shardIds: [1], shardReadyIds: [], shardReady: 0, shardTotal: 1,
            stableSinceAgeMs: 120000, guildCount: 21,
        },
        {
            role: 'sn3', nodeName: 'CloudeWave', ageMs: 200000, processHealth: 'running',
            shardIds: [2], shardReadyIds: [2], shardReady: 1, shardTotal: 1,
            stableSinceAgeMs: 120000, guildCount: 21,
        },
    ];
}

function assignmentsFixture() {
    return [
        { shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 3, ageMs: 2000 },
        { shardId: 1, ownerRole: 'sn2', preferredRole: 'sn2', epoch: 3, ageMs: 2000 },
        { shardId: 2, ownerRole: 'sn3', preferredRole: 'sn3', epoch: 3, ageMs: 2000 },
    ];
}

// ── 1. guild classifier ────────────────────────────────────────────────────

test('a guild is online only when its shard is owned by a live node and READY', () => {
    const nodes = new Map(nodesFixture().map(n => [n.role, n]));
    const owners = new Map([[0, { role: 'sn1', shardId: 0 }], [1, { role: 'sn2', shardId: 1 }]]);

    const online = classifyGuild(guildForShard(0), {
        shardCount: SHARDS, nodes, ownerByShard: owners, failureTimeoutMs: 60000,
    });
    assert.equal(online.status, 'online');
    assert.equal(online.online, true);
    assert.equal(online.reason, 'ready');

    const unready = classifyGuild(guildForShard(1), {
        shardCount: SHARDS, nodes, ownerByShard: owners, failureTimeoutMs: 60000,
    });
    assert.equal(unready.status, 'offline');
    assert.equal(unready.reason, 'shard_not_ready',
        'a fresh node with an unready shard must NOT be reported online');
});

test('an offline owner takes its guilds offline even if its last READY was true', () => {
    const nodes = new Map(nodesFixture().map(n => [n.role, n]));
    const owners = new Map([[2, { role: 'sn3', shardId: 2 }]]);
    const result = classifyGuild(guildForShard(2), {
        shardCount: SHARDS, nodes, ownerByShard: owners, failureTimeoutMs: 60000,
    });
    assert.equal(result.status, 'offline');
    assert.equal(result.reason, 'owner_offline');
    assert.equal(result.nodeHealth, 'offline');
});

test('missing facts are UNKNOWN, never offline', () => {
    const nodes = new Map(nodesFixture().map(n => [n.role, n]));
    // Unowned shard.
    const unowned = classifyGuild(guildForShard(5), {
        shardCount: SHARDS, nodes, ownerByShard: new Map(), failureTimeoutMs: 60000,
    });
    assert.equal(unowned.status, 'unknown');
    assert.equal(unowned.reason, 'shard_unowned');

    // No SHARD_COUNT configured.
    const noCount = classifyGuild(guildForShard(0), { shardCount: 0, nodes, ownerByShard: new Map() });
    assert.equal(noCount.status, 'unknown');
    assert.equal(noCount.reason, 'shard_count_unknown');

    // Legacy row without shard_ready_ids and a partial ready count.
    const legacy = { role: 'sn9', ageMs: 5000, shardIds: [3, 4], shardReady: 1, shardTotal: 2 };
    assert.equal(shardReadiness(legacy, 3), null, 'a partial count cannot say WHICH shard is ready');
    const unknown = classifyGuild(guildForShard(3), {
        shardCount: SHARDS,
        nodes: new Map([['sn9', legacy]]),
        ownerByShard: new Map([[3, { role: 'sn9', shardId: 3 }]]),
        failureTimeoutMs: 60000,
    });
    assert.equal(unknown.status, 'unknown');
    assert.equal(unknown.reason, 'shard_readiness_unknown');
});

test('a stale heartbeat is still online (late data is not an outage)', () => {
    const node = { role: 'sn1', ageMs: 45000, shardIds: [0], shardReadyIds: [0], shardTotal: 1 };
    assert.equal(nodeHealth(node, { failureTimeoutMs: 60000 }), 'stale');
    const result = classifyGuild(guildForShard(0), {
        shardCount: SHARDS,
        nodes: new Map([['sn1', node]]),
        ownerByShard: new Map([[0, { role: 'sn1', shardId: 0 }]]),
        failureTimeoutMs: 60000,
    });
    assert.equal(result.status, 'online');
});

test('the per-node report separates assigned / online / offline guilds and counts misclassifications', () => {
    const g0 = guildForShard(0), g1 = guildForShard(1), g2 = guildForShard(2);
    const report = buildNodeGuildReport({
        nodes: nodesFixture(),
        assignments: assignmentsFixture(),
        guilds: [g0, g1, g2],
        shardCount: SHARDS,
        failureTimeoutMs: 60000,
        recoveryStabilityMs: 60000,
        // The dashboard said g1 was absent even though the bot is in it — the
        // exact offline-list bug. g0 was correct; g2 was also said absent.
        reported: new Map([[g0, true], [g1, false], [g2, false]]),
        actualMemberIds: [g0, g1, g2],
    });

    const sn1 = report.nodes.find(n => n.role === 'sn1');
    const sn2 = report.nodes.find(n => n.role === 'sn2');
    const sn3 = report.nodes.find(n => n.role === 'sn3');
    assert.deepEqual([sn1.guildsAssigned, sn1.guildsOnline, sn1.guildsOffline], [1, 1, 0]);
    assert.deepEqual([sn2.guildsAssigned, sn2.guildsOnline, sn2.guildsOffline], [1, 0, 1]);
    assert.deepEqual([sn3.guildsAssigned, sn3.guildsOnline, sn3.guildsOffline], [1, 0, 1]);
    assert.equal(sn1.incorrectClassifications, 0);
    assert.equal(sn2.incorrectClassifications, 1, 'an active guild shown as absent is a misclassification');
    assert.equal(sn3.incorrectClassifications, 1);
    assert.equal(report.totals.incorrect, 2);
    assert.equal(report.totals.online, 1);
    assert.equal(report.totals.offline, 2);
    assert.deepEqual(sn1.healthyShards, [0]);
    assert.deepEqual(sn2.unhealthyShards, [1]);
    assert.equal(sn1.failoverStatus, 'serving');
    assert.equal(sn2.failoverStatus, 'degraded');
    assert.equal(sn3.failoverStatus, 'offline');
});

// ── 1b. pre-upgrade nodes: NULL telemetry is not "offline" ────────────────

/** The shape a node deployed before shard telemetry existed writes. */
function preUpgradeNode(overrides = {}) {
    return {
        role: 'sn1', nodeName: 'CloudeWave', ageMs: 5000, active: true,
        processHealth: 'healthy', shardIds: null, shardReady: null,
        shardReadyIds: null, shardTotal: null, guildCount: 1,
        stableSinceAgeMs: 120000, ...overrides,
    };
}

test('NULL shard telemetry stays NULL, not an empty READY list', () => {
    assert.equal(toShardIdArray(null), null, 'never published is not "nothing ready"');
    assert.equal(toShardIdArray(undefined), null);
    assert.deepEqual(toShardIdArray('[]'), [], 'an explicit empty list is preserved');
    assert.deepEqual(toShardIdArray([0, 2]), [0, 2]);
    assert.equal(toShardIdArray('not json'), null);
});

test('a pre-upgrade node with a complete guild cache is online by inference', () => {
    const g0 = guildForShard(0);
    const report = buildNodeGuildReport({
        nodes: [preUpgradeNode({ guildCount: 1 })],
        assignments: [{ shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 1, ageMs: 2000 }],
        guilds: [g0],
        shardCount: SHARDS,
        failureTimeoutMs: 60000,
        recoveryStabilityMs: 60000,
    });
    const sn1 = report.nodes.find(n => n.role === 'sn1');
    assert.equal(sn1.guildsOnline, 1, 'the node cached every guild assigned to it');
    assert.equal(sn1.guildsOffline, 0, 'missing per-shard data must never be called offline');
    assert.equal(sn1.guildsInferred, 1);
    assert.equal(sn1.healthyShards.length, 0, 'no shard was OBSERVED ready');
    assert.deepEqual(sn1.unknownShards, [0]);
    assert.equal(sn1.shardsInferred, true);
    assert.equal(sn1.failoverStatus, 'serving', 'a complete cache is serving evidence');
    assert.equal(sn1.incorrectClassifications, null, 'no audit inputs means unknown, not zero');
    assert.equal(report.guilds[0].reason, 'guild_cache_complete');
    assert.equal(report.guilds[0].confidence, 'inferred');
    assert.equal(report.totals.inferred, 1);
});

test('a pre-upgrade node with a short guild cache is unknown, never offline', () => {
    const g0 = guildForShard(0), g1 = guildForShard(1);
    const report = buildNodeGuildReport({
        nodes: [preUpgradeNode({ guildCount: 1 })],
        assignments: [
            { shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 1, ageMs: 2000 },
            { shardId: 1, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 1, ageMs: 2000 },
        ],
        guilds: [g0, g1],
        shardCount: SHARDS,
        failureTimeoutMs: 60000,
        recoveryStabilityMs: 60000,
    });
    const sn1 = report.nodes.find(n => n.role === 'sn1');
    assert.equal(sn1.guildsAssigned, 2);
    assert.equal(sn1.guildsOnline, 0);
    assert.equal(sn1.guildsOffline, 0, 'a short cache is not proof of an outage');
    assert.equal(sn1.guildsUnknown, 2);
    assert.equal(sn1.failoverStatus, 'unknown');
});

test('an explicit empty READY list is still an observed outage', () => {
    const g0 = guildForShard(0);
    const report = buildNodeGuildReport({
        nodes: [preUpgradeNode({ shardIds: [0], shardReadyIds: [], shardReady: 0, shardTotal: 1 })],
        assignments: [{ shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 1, ageMs: 2000 }],
        guilds: [g0],
        shardCount: SHARDS,
        failureTimeoutMs: 60000,
        recoveryStabilityMs: 60000,
    });
    const sn1 = report.nodes.find(n => n.role === 'sn1');
    assert.equal(sn1.guildsOffline, 1);
    assert.equal(sn1.guildsInferred, 0);
    assert.deepEqual(sn1.unhealthyShards, [0]);
    assert.equal(sn1.failoverStatus, 'degraded');
    assert.equal(report.guilds[0].reason, 'shard_not_ready');
    assert.equal(report.guilds[0].confidence, 'observed');
});

test('guildCacheComplete refuses a node that says it is not serving', () => {
    assert.equal(guildCacheComplete({ active: false, guildCount: 10 }, 5), false);
    assert.equal(guildCacheComplete({ active: true, guildCount: 10 }, 5), true);
    assert.equal(guildCacheComplete({ active: true, guildCount: 4 }, 5), false);
    assert.equal(guildCacheComplete({ active: true, guildCount: null }, 5), false);
    assert.equal(guildCacheComplete({ active: true, guildCount: 10 }, 0), false);
});

// ── 2. timing ──────────────────────────────────────────────────────────────

test('effective timing uses the real 30s heartbeat and two-beat failure floor', () => {
    const config = resolveShardConfig({ SHARD_COUNT: '12' }, { role: 'sn1' });
    assert.equal(config.timing.heartbeatMs, 30000, 'the node heartbeat loop is 30s');
    assert.equal(config.timing.failureTimeoutMs, 60000, 'two missed 30s beats');
    assert.equal(config.timing.leaseMs, 60000);
    assert.equal(config.timing.reconcileIntervalMs, 10000);
    assert.equal(config.timing.reclaimAfterMs, 60000);

    const summary = timingSummary(config);
    assert.equal(summary.missedHeartbeats, 2);
    assert.equal(summary.worstCaseFailoverMs, 70000, 'lease lapse + one reconcile tick');
    assert.equal(summary.leaseRenewIntervalMs, 10000);
});

test('a failure timeout shorter than two published beats is raised, not accepted', () => {
    const config = resolveShardConfig({
        SHARD_COUNT: '12',
        SHARD_FAILURE_TIMEOUT_MS: '45000',
    }, { role: 'sn1' });
    assert.equal(config.timing.failureTimeoutMs, 60000);
    assert.ok(config.timing.warnings.some(w => /shorter than two heartbeats/.test(w)));
});

// ── 3. dashboard REST helpers ──────────────────────────────────────────────

function fakeResponse(status, body, headers = {}) {
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: { get: (name) => headers[String(name).toLowerCase()] ?? null },
        text: async () => (body == null ? '' : JSON.stringify(body)),
    };
}

function freshDiscord() {
    delete require.cache[require.resolve('../dashboard/discord')];
    return require('../dashboard/discord');
}

test('a 429 is retried and a later success is still presence', async () => {
    const realFetch = global.fetch;
    const seen = [];
    global.fetch = async (url) => {
        seen.push(url);
        if (seen.length === 1) return fakeResponse(429, { retry_after: 0.001 }, { 'retry-after': '0.001' });
        return fakeResponse(200, { id: '1', name: 'G' });
    };
    try {
        const discord = freshDiscord();
        const guild = await discord.getBotGuild('1');
        assert.equal(guild.id, '1');
        assert.equal(seen.length, 2, 'the 429 was retried');
    } finally {
        global.fetch = realFetch;
    }
});

test('a 404 is a definitive absence and is never retried', async () => {
    const realFetch = global.fetch;
    let calls = 0;
    global.fetch = async () => { calls++; return fakeResponse(404, { message: 'Unknown Guild' }); };
    try {
        const discord = freshDiscord();
        await assert.rejects(() => discord.getBotGuild('1'));
        assert.equal(calls, 1);
        assert.equal(discord.isDefinitiveAbsence({ status: 404 }), true);
        assert.equal(discord.isTransientDiscordError({ status: 404 }), false);
        assert.equal(discord.isTransientDiscordError({ status: 429 }), true);
        assert.equal(discord.isTransientDiscordError(new Error('ECONNRESET')), true);
    } finally {
        global.fetch = realFetch;
    }
});

test('the bot guild list is null (unknown) on failure, never an empty list', async () => {
    const realFetch = global.fetch;
    global.fetch = async () => fakeResponse(500, { message: 'boom' });
    try {
        const discord = freshDiscord();
        const list = await discord.getBotGuilds();
        assert.equal(list, null, 'an unreadable list must not mean "the bot is in no guilds"');
        const map = await discord.getBotGuildMap();
        assert.equal(map, null);
    } finally {
        global.fetch = realFetch;
    }
});

// ── 4. dashboard HTTP presence + fleet diagnostics ─────────────────────────

const DASH = path.join(__dirname, '..', 'dashboard');
const GUILD = '123456789012345678';
const MANAGE_GUILD = 0x20;

const behavior = { guildMap: null, probeError: null, botGuilds: null };
let nodeStatsFixture = { nodes: [], assignments: [], shardCount: 12, thresholdMs: 60000, timing: null };

function mockDb() {
    return {
        getPlatformStats: async () => ({ servers: 0, features: {} }),
        getNodeStats: async () => nodeStatsFixture,
        getLivePolls: async () => [], getLiveGiveaways: async () => [],
        getEndedLivePolls: async () => [], getEndedLiveGiveaways: async () => [],
        getGuildConfig: async () => ({ server: {}, welcome: {}, logging: {}, reactionRoles: [], automod: {}, ticketPanels: [] }),
        getGuildConfigSummaries: async () => new Map(),
        getServerSettings: async () => ({}),
        upsertServerSettings: async (gid, patch) => patch,
        getAntiNukeLockdown: async () => ({ active: false }),
        getAntiNukeIncidentSummary: async () => ({ total: 0, byAction: [] }),
        addWebsiteLog: async () => {},
    };
}

function mockDiscord() {
    return {
        getBotSelf: async () => ({ id: '999', username: 'PrimeBot' }),
        getBotGuildCount: async () => 1,
        getBotGuild: async (guildId) => {
            if (behavior.probeError) throw behavior.probeError;
            return { id: guildId, name: 'Test Guild', icon: null, owner_id: '1', approximate_member_count: 5 };
        },
        getBotGuilds: async () => behavior.botGuilds,
        getBotGuildMap: async () => behavior.guildMap,
        getUserGuilds: async () => [{ id: GUILD, name: 'Test Guild', owner: true, permissions: String(MANAGE_GUILD) }],
        canManageGuild: (perms) => (Number(perms) & MANAGE_GUILD) === MANAGE_GUILD,
        isDefinitiveAbsence: (err) => Number(err && err.status) === 403 || Number(err && err.status) === 404,
        isTransientDiscordError: () => true,
        getGuildChannels: async () => [],
        getGuildRoles: async () => [],
        computeBotPermissions: async () => 0n,
    };
}

let app = null;
let server = null;
let testStore = null;

function boot() {
    if (server) return server;
    const saved = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-secret';
    process.env.DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '999';
    process.env.DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || 'secret';
    process.env.DASHBOARD_BOT_TOKEN = process.env.DASHBOARD_BOT_TOKEN || 'fake-token';

    const realSession = require('express-session');
    testStore = new realSession.MemoryStore();
    const wrappedSession = function (opts) { return realSession({ ...opts, store: testStore }); };
    Object.assign(wrappedSession, realSession);

    const origLoad = Module._load;
    Module._load = function (request, parent) {
        const fromDash = parent && parent.filename && parent.filename.startsWith(DASH + path.sep);
        if (fromDash && request === './db') return mockDb();
        if (fromDash && request === './discord') return mockDiscord();
        if (fromDash && request === '../server/seasonDb') throw new Error('mock: no season pool');
        if (fromDash && request === 'express-session') return wrappedSession;
        if (fromDash && request === '../utils/botRoles') {
            return {
                canBypassFeatureGates: async () => false,
                getRole: async () => 'user',
                getRoleInfo: () => ({ label: 'User' }),
            };
        }
        if (fromDash && request === '../utils/betaManager') {
            return { canAccess: async () => false, isAllowed: async () => false, isEnabled: async () => false };
        }
        return origLoad.apply(this, arguments);
    };
    try {
        delete require.cache[require.resolve('../dashboard/server')];
        app = require('../dashboard/server');
    } finally {
        Module._load = origLoad;
        if (saved !== undefined) process.env.DATABASE_URL = saved;
    }
    return app;
}

function get(urlPath, cookie) {
    return new Promise((resolve, reject) => {
        const req = http.request({
            port: server.address().port, path: urlPath, method: 'GET',
            headers: { Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
        }, (res) => {
            let data = '';
            res.on('data', c => (data += c));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
        });
        req.on('error', reject);
        req.end();
    });
}

function signIn() {
    const sign = require('cookie-signature').sign;
    const sid = 'fleet-diag-' + Math.random().toString(36).slice(2);
    const record = {
        cookie: { expires: new Date(Date.now() + 60 * 60 * 1000), maxAge: 60 * 60 * 1000, originalMaxAge: 60 * 60 * 1000 },
        user: { id: '1', username: 'admin', avatar: null },
        accessToken: 'tok',
        idleExpiresAt: Date.now() + 60 * 60 * 1000,
        guilds: [{ id: GUILD, name: 'Test Guild', owner: true, permissions: String(MANAGE_GUILD) }],
        guildsFetchedAt: Date.now(),
    };
    return new Promise((resolve, reject) => {
        testStore.set(sid, record, (err) => {
            if (err) return reject(err);
            const secret = process.env.SESSION_SECRET || 'test-secret';
            resolve(`primebot.sid=s:${sign(sid, secret)}`);
        });
    });
}

test.before(async () => {
    const a = boot();
    await new Promise(resolve => { server = a.listen(0, resolve); });
});
test.after(() => new Promise(resolve => { if (server) server.close(resolve); }));

test('/api/guilds reports a transient probe failure as UNKNOWN, not absent', async () => {
    behavior.guildMap = null;
    behavior.probeError = Object.assign(new Error('rate limited'), { status: 429 });
    const cookie = await signIn();
    const res = await get('/api/guilds', cookie);
    assert.equal(res.status, 200, res.body);
    const body = JSON.parse(res.body);
    const row = body.guilds.find(g => g.id === GUILD);
    assert.equal(row.botStatus, 'unknown');
    assert.equal(row.botPresent, null, 'unknown presence must never be reported as false');
});

test('/api/guilds uses the authoritative list and reports a real absence as absent', async () => {
    behavior.probeError = null;
    behavior.guildMap = new Map();
    const cookie = await signIn();
    const absent = JSON.parse((await get('/api/guilds', cookie)).body);
    assert.equal(absent.guilds.find(g => g.id === GUILD).botStatus, 'absent');

    behavior.guildMap = new Map([[GUILD, { id: GUILD, name: 'Test Guild' }]]);
    const present = JSON.parse((await get('/api/guilds', cookie)).body);
    const row = present.guilds.find(g => g.id === GUILD);
    assert.equal(row.botStatus, 'present');
    assert.equal(row.botPresent, true);
});

test('/api/status/fleet exposes per-node owned/healthy/guild counts and runtime timing', async () => {
    const g0 = guildForShard(0), g1 = guildForShard(1), g2 = guildForShard(2);
    nodeStatsFixture = {
        nodes: nodesFixture(),
        assignments: assignmentsFixture(),
        shardCount: SHARDS,
        thresholdMs: 60000,
        timing: resolveShardConfig({ SHARD_COUNT: String(SHARDS) }).timing,
        lease: null,
    };
    behavior.botGuilds = [{ id: g0 }, { id: g1 }, { id: g2 }];

    const res = await get('/api/status/fleet');
    assert.equal(res.status, 200, res.body);
    const body = JSON.parse(res.body);
    const sn1 = body.nodes.find(n => n.role === 'sn1');
    const sn2 = body.nodes.find(n => n.role === 'sn2');
    const sn3 = body.nodes.find(n => n.role === 'sn3');
    assert.deepEqual(sn1.ownedShards, [0]);
    assert.deepEqual(sn1.healthyShards, [0]);
    assert.equal(sn1.guildsAssigned, 1);
    assert.equal(sn1.guildsOnline, 1);
    assert.deepEqual(sn2.unhealthyShards, [1]);
    assert.equal(sn2.guildsOffline, 1);
    assert.equal(sn3.health, 'offline');
    assert.equal(sn3.guildsOffline, 1);
    assert.equal(body.totals.online, 1);
    assert.equal(body.totals.offline, 2);
    assert.equal(body.timing.heartbeatMs, 30000);
    assert.equal(body.timing.reclaimAfterMs, 60000);
    assert.equal(body.timingSource, 'nodes');
    assert.equal(body.guildListAvailable, true);
    assert.equal(sn1.incorrectClassifications, null,
        'no audit inputs means the correctness check is unknown, not 0');
});

test('/api/status/fleet infers online from a complete cache on a pre-upgrade node', async () => {
    const g0 = guildForShard(0);
    nodeStatsFixture = {
        nodes: [{
            role: 'sn1', label: 'Cluster 1', nodeName: 'CloudeWave', ageMs: 5000,
            active: true, health: 'online',
            // Exactly what a node deployed before shard telemetry writes.
            shardIds: null, shardReady: null, shardReadyIds: null, shardTotal: null,
            guildCount: 1, stableSinceAgeMs: 120000, lastHeartbeat: new Date().toISOString(),
        }],
        assignments: [{ shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', epoch: 1, ageMs: 2000 }],
        shardCount: SHARDS,
        thresholdMs: 60000,
        timing: resolveShardConfig({ SHARD_COUNT: String(SHARDS) }).timing,
        timingSource: 'config',
        lease: null,
    };
    behavior.botGuilds = [{ id: g0 }];

    const body = JSON.parse((await get('/api/status/fleet')).body);
    const sn1 = body.nodes.find(n => n.role === 'sn1');
    assert.equal(sn1.guildsAssigned, 1);
    assert.equal(sn1.guildsOnline, 1, 'a complete guild cache is online evidence');
    assert.equal(sn1.guildsOffline, 0, 'missing shard telemetry must not read as offline');
    assert.equal(sn1.guildsInferred, 1);
    assert.equal(sn1.shardsInferred, true);
    assert.equal(sn1.failoverStatus, 'serving');
    assert.equal(body.totals.online, 1);
    assert.equal(body.totals.offline, 0);
    assert.equal(body.totals.inferred, 1);
    assert.equal(body.timingSource, 'config',
        'configured timing is labelled, never presented as the nodes runtime values');
});
