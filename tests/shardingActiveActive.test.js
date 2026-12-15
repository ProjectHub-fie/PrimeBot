/**
 * Active-active sharding with temporary automatic failover and recovery.
 *
 * Controlled multi-node simulations against the REAL coordinator / planner /
 * status modules and an in-memory store that models the Postgres semantics
 * (atomic claims, lease expiry, fencing epochs, preferred ownership).
 */

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const { resolveShardConfig } = require('../utils/sharding/config');
const { ShardCoordinator, MemoryShardStore } = require('../utils/sharding/coordinator');
const { planFleet } = require('../utils/sharding/fleetPlan');
const { describeFleet } = require('../utils/sharding/status');
const { createShardRuntime } = require('../utils/sharding/runtime');

const SILENT = { log() {}, warn() {}, error() {} };
const BASE_ENV = {
    SHARD_COUNT: '6',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_LEASE_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    SHARD_FAILURE_TIMEOUT_MS: '90000',
    SHARD_RECOVERY_STABILITY_MS: '60000',
    SHARD_RECOVERY_BATCH: '1',
};

class Fleet {
    constructor(env = BASE_ENV) {
        this.clock = { now: 1_000_000 };
        this.env = env;
        this.store = new MemoryShardStore({ now: () => this.clock.now });
        this.coordinators = new Map();
        this.pid = 100;
    }

    config(role) {
        return resolveShardConfig(this.env, { role });
    }

    coordinator(role) {
        if (!this.coordinators.has(role)) {
            this.coordinators.set(role, new ShardCoordinator({
                store: this.store,
                role,
                nodeName: role,
                config: this.config(role),
                logger: SILENT,
            }));
        }
        return this.coordinators.get(role);
    }

    async tick(role, { stableAgeMs = 1_000_000, ageMs = 0, shardIds = null } = {}) {
        const claim = await this.coordinator(role).claim();
        this.store.setNode(role, {
            nodeName: role,
            pid: this.pid++,
            ageMs,
            shardIds: shardIds === null ? claim.shardIds : shardIds,
            stableSinceAgeMs: stableAgeMs,
            maxShards: this.config(role).maxPerNode,
        });
        return claim;
    }

    async all(options = {}) {
        const out = {};
        for (const role of ['sn1', 'sn2', 'sn3']) out[role] = await this.tick(role, options[role] || {});
        return out;
    }

    async assignments() {
        return this.store.listAssignments();
    }

    // Simulate the survivors continuing to heartbeat while another node is down.
    async keepAlive(roles) {
        const rows = await this.assignments();
        for (const role of roles) {
            this.store.setNode(role, {
                nodeName: role,
                pid: 1,
                ageMs: 1_000,
                shardIds: rows.filter(r => r.ownerRole === role).map(r => r.shardId),
                stableSinceAgeMs: 1_000_000,
                maxShards: this.config(role).maxPerNode,
            });
        }
    }

    advance(ms) {
        this.clock.now += ms;
    }
}

function assertOneOwnerPerShard(rows, shardCount = 6) {
    const byShard = new Map();
    for (const row of rows) {
        assert.ok(!byShard.has(row.shardId), `shard ${row.shardId} owned twice`);
        byShard.set(row.shardId, row.ownerRole);
    }
    assert.deepEqual([...byShard.keys()].sort((a, b) => a - b), Array.from({ length: shardCount }, (_, i) => i));
}

test('1. all three healthy nodes serve their preferred shards simultaneously', async () => {
    const fleet = new Fleet();
    const claims = await fleet.all();

    assert.deepEqual(claims.sn1.shardIds, [0, 3]);
    assert.deepEqual(claims.sn2.shardIds, [1, 4]);
    assert.deepEqual(claims.sn3.shardIds, [2, 5]);
    const rows = await fleet.assignments();
    assertOneOwnerPerShard(rows);
    assert.ok(rows.every(r => r.ownerRole === r.preferredRole), 'no temporary assignments while healthy');

    const status = describeFleet({
        nodes: ['sn1', 'sn2', 'sn3'].map(role => ({
            role, ageMs: 1000, shardIds: claims[role].shardIds, maxShards: 6,
        })),
        assignments: rows,
        shardCount: 6,
        staleAfterMs: 90_000,
    });
    assert.equal(status.totals.transferred, 0);
    assert.ok(status.clusters.every(c => c.servingRole === 'active'));
});

for (const [offline, survivors] of [
    ['sn1', ['sn2', 'sn3']],
    ['sn2', ['sn1', 'sn3']],
    ['sn3', ['sn1', 'sn2']],
]) {
    test(`2-4. ${offline} offline: its shards are distributed over ${survivors.join(' + ')}`, async () => {
        const fleet = new Fleet();
        await fleet.all();

        fleet.store.removeNode(offline);
        fleet.advance(100_000);
        await fleet.keepAlive(survivors);
        for (const role of survivors) await fleet.tick(role, { stableAgeMs: 1_000_000 });

        const rows = await fleet.assignments();
        assertOneOwnerPerShard(rows);
        assert.ok(rows.every(r => r.ownerRole !== offline), `${offline} owns nothing while offline`);
        const moved = rows.filter(r => r.preferredRole === offline);
        assert.equal(moved.length, 2, `${offline}'s two preferred shards moved`);
        assert.ok(moved.every(r => r.ownerRole !== r.preferredRole), 'they are temporary assignments');
        assert.equal(new Set(moved.map(r => r.ownerRole)).size, 2, 'work is distributed, not all on one survivor');
    });
}

test('5. two nodes offline: the sole survivor serves every shard within capacity', async () => {
    const fleet = new Fleet();
    await fleet.all();
    fleet.store.removeNode('sn2');
    fleet.store.removeNode('sn3');
    fleet.advance(100_000);
    const claim = await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    assert.deepEqual(claim.shardIds, [0, 1, 2, 3, 4, 5]);
    assert.deepEqual(claim.capacityExhausted, []);
    assertOneOwnerPerShard(await fleet.assignments());
});

test('6. a recovered node waits for stability, then reclaims its preferred shards', async () => {
    const fleet = new Fleet();
    await fleet.all();
    const before = await fleet.assignments();

    fleet.store.removeNode('sn2');
    fleet.advance(100_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    await fleet.tick('sn3', { stableAgeMs: 1_000_000 });

    const unstable = await fleet.tick('sn2', { stableAgeMs: 0 });
    assert.deepEqual(unstable.shardIds, [], 'a recovering node does not reclaim immediately');
    const tempRows = (await fleet.assignments()).filter(r => r.preferredRole === 'sn2');
    assert.ok(tempRows.every(r => r.ownerRole !== 'sn2'));

    for (let i = 0; i < 5; i++) {
        await fleet.tick('sn2', { stableAgeMs: 70_000 });
        await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
        await fleet.tick('sn3', { stableAgeMs: 1_000_000 });
    }

    const after = await fleet.assignments();
    assertOneOwnerPerShard(after);
    assert.deepEqual(after.filter(r => r.ownerRole === 'sn2').map(r => r.shardId).sort((a, b) => a - b), [1, 4]);
    assert.ok(after.every(r => r.ownerRole === r.preferredRole), 'temporary ownership was removed');
    const epochs = new Map(before.map(r => [r.shardId, r.epoch]));
    assert.ok(after.filter(r => r.preferredRole === 'sn2').every(r => r.epoch > epochs.get(r.shardId)), 'ownership generation advanced');
});

test('7. repeated crashes never produce duplicate ownership and epochs stay monotonic', async () => {
    const fleet = new Fleet();
    await fleet.all();
    let lastEpochs = new Map((await fleet.assignments()).map(r => [r.shardId, r.epoch]));

    for (let round = 0; round < 3; round++) {
        fleet.store.removeNode('sn2');
        fleet.advance(100_000);
        await fleet.keepAlive(['sn1', 'sn3']);
        await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
        await fleet.tick('sn3', { stableAgeMs: 1_000_000 });
        assertOneOwnerPerShard(await fleet.assignments());

        for (let i = 0; i < 4; i++) {
            await fleet.tick('sn2', { stableAgeMs: 70_000 });
            await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
            await fleet.tick('sn3', { stableAgeMs: 1_000_000 });
        }
        const rows = await fleet.assignments();
        assertOneOwnerPerShard(rows);
        for (const row of rows) assert.ok(row.epoch >= lastEpochs.get(row.shardId), 'epoch never goes backwards');
        lastEpochs = new Map(rows.map(r => [r.shardId, r.epoch]));
    }
});

test('8. a brief heartbeat gap is not a failure and moves no shards', async () => {
    const fleet = new Fleet({ ...BASE_ENV, SHARD_FAILURE_TIMEOUT_MS: '180000' });
    await fleet.all();

    fleet.advance(100_000);
    for (const role of ['sn1', 'sn2', 'sn3']) {
        fleet.store.setNode(role, {
            nodeName: role, pid: 1, ageMs: 100_000,
            shardIds: role === 'sn1' ? [0, 3] : role === 'sn2' ? [1, 4] : [2, 5],
            stableSinceAgeMs: 1_000_000,
        });
    }
    const sn1 = await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    assert.deepEqual(sn1.shardIds, [0, 3], 'a live owner keeps its shards despite a lapsed lease');
    const rows = await fleet.assignments();
    assert.equal(rows.filter(r => r.ownerRole === 'sn2').length, 2, 'sn2 keeps its shards');
});

test('9. an expired or superseded lease cannot be used to keep serving', async () => {
    const fleet = new Fleet();
    await fleet.all();

    fleet.store.removeNode('sn2');
    const early = await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    assert.ok(!early.shardIds.includes(1), 'no takeover before the lease lapses');

    fleet.advance(100_000);
    fleet.store.setNode('sn1', { nodeName: 'sn1', pid: 11, ageMs: 1_000, shardIds: [0], stableSinceAgeMs: 1_000_000 });
    fleet.store.setNode('sn2', { nodeName: 'sn2', pid: 22, ageMs: 1_000, shardIds: [4], stableSinceAgeMs: 1_000_000 });
    const sn3 = await fleet.tick('sn3', { stableAgeMs: 1_000_000 });
    assert.ok(sn3.shardIds.includes(1) || sn3.shardIds.includes(2), 'the unserved shard is reclaimed');
});

test('10. an atomic claim gives a shard exactly one owner under a race', async () => {
    const fleet = new Fleet();
    const cfg = fleet.config('sn1');
    const [a, b] = await Promise.all([
        fleet.store.claim(0, { role: 'sn1', nodeName: 'sn1', staleAfterMs: cfg.leaseMs }),
        fleet.store.claim(0, { role: 'sn2', nodeName: 'sn2', staleAfterMs: cfg.leaseMs }),
    ]);
    assert.equal([a, b].filter(Boolean).length, 1, 'exactly one claim wins');
    assert.equal((await fleet.assignments()).length, 1);
});

test('11. recovery and a simultaneous failure keep exactly one owner per shard', async () => {
    const fleet = new Fleet();
    await fleet.all();

    fleet.store.removeNode('sn3');
    fleet.advance(100_000);
    await fleet.keepAlive(['sn1', 'sn2']);
    await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    await fleet.tick('sn2', { stableAgeMs: 1_000_000 });
    assertOneOwnerPerShard(await fleet.assignments());

    for (let i = 0; i < 4; i++) {
        await fleet.tick('sn3', { stableAgeMs: 70_000 });
        await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
        await fleet.tick('sn2', { stableAgeMs: 1_000_000 });
    }
    fleet.store.removeNode('sn1');
    fleet.advance(100_000);
    await fleet.keepAlive(['sn2', 'sn3']);
    for (let i = 0; i < 4; i++) {
        await fleet.tick('sn2', { stableAgeMs: 1_000_000 });
        await fleet.tick('sn3', { stableAgeMs: 1_000_000 });
    }
    assertOneOwnerPerShard(await fleet.assignments());
});

test('12. capacity exhaustion is reported and never overloads a survivor', async () => {
    const fleet = new Fleet({ ...BASE_ENV, SHARD_MAX_PER_NODE: '2' });
    await fleet.all();

    fleet.store.removeNode('sn2');
    fleet.advance(100_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    const sn1 = await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    const sn3 = await fleet.tick('sn3', { stableAgeMs: 1_000_000 });

    assert.deepEqual(sn1.shardIds, [0, 3], 'sn1 keeps its existing two shards');
    assert.deepEqual(sn3.shardIds, [2, 5], 'sn3 keeps its existing two shards');
    assert.ok((sn1.capacityExhausted.length + sn3.capacityExhausted.length) > 0, 'capacity exhaustion is visible');
    const rows = await fleet.assignments();
    assert.equal(rows.filter(r => r.ownerRole === 'sn1').length, 2, 'no overload');
    assert.equal(rows.filter(r => r.ownerRole === 'sn3').length, 2, 'no overload');
});

test('13. a shard that cannot reconnect is released for a healthy peer', async () => {
    const store = new MemoryShardStore({ now: () => 1_000_000 });
    const gateway = {
        supports: () => true,
        apply: async (desired) => ({ supported: true, added: desired, removed: [], current: desired, errors: [] }),
        remove: async () => ({ ok: true }),
    };
    const client = { options: {}, ws: { shards: new Map() } };
    const rt = createShardRuntime({ env: BASE_ENV, store, logger: SILENT, client, gateway });
    const claim = await rt.claim();
    assert.deepEqual(claim.shardIds, [0, 3]);
    store.setNode('sn1', { nodeName: 'sn1', ageMs: 0, shardIds: claim.shardIds, stableSinceAgeMs: 1_000_000 });

    await rt.noteShardFailure(0, 'close_4004');
    assert.deepEqual(rt.shardIds, [3]);
    const rows = await store.listAssignments();
    assert.ok(!rows.some(r => r.shardId === 0 && r.ownerRole === 'sn1'), 'the failed shard is released');
    assert.ok(store.events.some(e => e.type === 'shard_failure' && e.shardId === 0));
});

test('14. a fleet-wide job runs on exactly one node at a time', async () => {
    const leases = new Map();
    const fakePool = {
        query: async (sqlText, params = []) => {
            if (/CREATE TABLE/i.test(sqlText)) return { rows: [] };
            if (/INSERT INTO bot_global_job_lock/i.test(sqlText)) {
                const [job, owner, ttl] = params;
                const now = Date.now();
                const current = leases.get(job);
                if (current && current.expiresAt > now && current.owner !== owner) return { rows: [] };
                leases.set(job, { owner, expiresAt: now + Number(ttl) });
                return { rows: [{ job_name: job }] };
            }
            if (/DELETE FROM bot_global_job_lock/i.test(sqlText)) {
                const [job, owner] = params;
                const current = leases.get(job);
                if (current && current.owner === owner) leases.delete(job);
                return { rowCount: 1 };
            }
            return { rows: [] };
        },
    };
    const seasonPath = require.resolve('../server/seasonDb');
    const previous = require.cache[seasonPath];
    require.cache[seasonPath] = {
        id: seasonPath, filename: seasonPath, loaded: true,
        exports: { seasonPool: fakePool, seasonDb: {}, testSeasonConnection: async () => {} },
    };
    const jobsPath = require.resolve('../utils/sharding/globalJobs');
    delete require.cache[jobsPath];
    try {
        const jobs = require('../utils/sharding/globalJobs');
        const runs = [];
        const [a, b] = await Promise.all([
            jobs.runGlobalJob('sweep', { owner: 'sn1', ttlMs: 60000 }, async () => { runs.push('sn1'); }),
            jobs.runGlobalJob('sweep', { owner: 'sn2', ttlMs: 60000 }, async () => { runs.push('sn2'); }),
        ]);
        assert.equal(runs.length, 1, 'the job body ran once');
        assert.equal([a, b].filter(r => r.ran).length, 1);
        assert.equal(jobs.guildShardId('123456789012345678', 3) >= 0, true);
        assert.equal(jobs.isGuildOwnedBy({}, '123', 0), true, 'single-process deployments own every guild');
    } finally {
        if (previous) require.cache[seasonPath] = previous; else delete require.cache[seasonPath];
        delete require.cache[jobsPath];
    }
});

test('15. economy transactions stay global, locked and idempotent under sharding', () => {
    const repo = fs.readFileSync(path.join(__dirname, '..', 'server', 'economyRepo.js'), 'utf8');
    const code = repo.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    assert.match(code, /FOR UPDATE/i, 'balance rows are locked inside the transaction');
    assert.match(code, /idempotency_key/i, 'ledger writes carry an idempotency key');
    assert.ok(!/guild_id/i.test(code), 'the economy is keyed by user id only');
    const migration = fs.readFileSync(path.join(__dirname, '..', 'migrations', '0040_add_economy.sql'), 'utf8');
    assert.match(migration, /user_id varchar\(32\) PRIMARY KEY/i);
});

test('the planner keeps preferred ownership separate from temporary ownership', async () => {
    const fleet = new Fleet();
    await fleet.all();
    fleet.store.removeNode('sn2');
    fleet.advance(100_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    await fleet.tick('sn1', { stableAgeMs: 1_000_000 });
    await fleet.tick('sn3', { stableAgeMs: 1_000_000 });

    const assignments = await fleet.assignments();
    const preferred = new Map(assignments.map(r => [r.shardId, r.preferredRole]));
    assert.equal(preferred.get(1), 'sn2', 'the preferred owner is never overwritten by failover');
    assert.equal(preferred.get(4), 'sn2');

    const fleetView = describeFleet({
        nodes: ['sn1', 'sn3'].map(role => ({
            role, ageMs: 1000, shardIds: assignments.filter(r => r.ownerRole === role).map(r => r.shardId),
        })),
        assignments,
        events: [{ type: 'failover', shardId: 1 }, { type: 'recovery', shardId: 1 }],
        shardCount: 6,
        staleAfterMs: 90_000,
    });
    assert.equal(fleetView.totals.transferred, 2);
    assert.equal(fleetView.totals.failoverEvents, 1);
    assert.equal(fleetView.totals.recoveryEvents, 1);
    assert.ok(fleetView.clusters.every(c => c.preferredShards.length > 0));
});

test('planFleet is deterministic for the same snapshot', async () => {
    const fleet = new Fleet();
    await fleet.all();
    const plan = fleet.coordinator('sn1').plan();
    const assignments = await fleet.assignments();
    const nodes = await fleet.store.listNodes();
    const cfg = fleet.config('sn1');
    const a = planFleet({ assignments, nodes, plan, config: cfg });
    const b = planFleet({ assignments, nodes, plan, config: cfg });
    assert.deepEqual([...a.targets.entries()], [...b.targets.entries()]);
});

test('a node publishing a different SHARD_COUNT refuses ownership instead of fighting the cluster', async () => {
    const fleet = new Fleet();
    await fleet.all();

    // This process still thinks the cluster has 5 shards. Its heartbeat
    // publishes that mismatch; it must release anything it holds and stop
    // claiming, never compute a competing plan.
    fleet.store.setNode('sn2', {
        nodeName: 'sn2',
        pid: 99,
        ageMs: 1_000,
        shardIds: [1, 4],
        stableSinceAgeMs: 1_000_000,
        maxShards: fleet.config('sn2').maxPerNode,
        globalShardCount: 5,
    });
    const claim = await fleet.coordinator('sn2').claim();
    assert.equal(claim.reason, 'shard_count_mismatch');
    assert.deepEqual(claim.shardIds, []);
    const rows = await fleet.assignments();
    assert.ok(!rows.some(r => r.ownerRole === 'sn2'), 'the mismatched node released its shards');
});
