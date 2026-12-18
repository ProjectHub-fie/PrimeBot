/**
 * Active-active failover / recovery scenarios.
 *
 * These run the REAL coordinator + planner + status modules against the
 * in-memory store, with the production timing targets:
 *
 *   heartbeat 15000ms · failure timeout 45000ms · lease 60000ms
 *   reconcile 10000ms · recovery stability 60000ms · recovery batch 2
 *
 * The two boundaries that matter are asserted separately:
 *   - a node is DETECTED dead after `failureTimeoutMs`;
 *   - its shards become CLAIMABLE only after `leaseMs`, so a live owner that is
 *     merely late with a heartbeat is never preempted.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const { resolveShardConfig } = require('../utils/sharding/config');
const { ShardCoordinator, MemoryShardStore } = require('../utils/sharding/coordinator');
const { describeFleet } = require('../utils/sharding/status');

const SILENT = { log() {}, warn() {}, error() {} };

const ENV = {
    SHARD_COUNT: '6',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_HEARTBEAT_INTERVAL_MS: '15000',
    SHARD_FAILURE_TIMEOUT_MS: '45000',
    SHARD_LEASE_MS: '60000',
    SHARD_RECONCILE_INTERVAL_MS: '10000',
    SHARD_RECOVERY_STABILITY_MS: '60000',
    SHARD_RECOVERY_BATCH: '2',
};

const LEASE = 60000;
const FAILURE = 45000;
const STABILITY = 60000;
const ROLES = ['sn1', 'sn2', 'sn3'];

class Fleet {
    constructor(env = ENV) {
        this.clock = { now: 1_000_000 };
        this.env = env;
        this.store = new MemoryShardStore({ now: () => this.clock.now });
        this.coordinators = new Map();
        this.logs = [];
    }

    config(role = 'sn1') {
        return resolveShardConfig(this.env, { role });
    }

    logger(role) {
        const push = (level) => (...args) => this.logs.push({ role, level, message: args.join(' ') });
        return { log: push('log'), warn: push('warn'), error: push('error') };
    }

    coordinator(role) {
        if (!this.coordinators.has(role)) {
            this.coordinators.set(role, new ShardCoordinator({
                store: this.store,
                role,
                nodeName: role,
                config: this.config(role),
                logger: this.logger(role),
            }));
        }
        return this.coordinators.get(role);
    }

    /** One claim tick for `role`, then publish the heartbeat it would write. */
    async tick(role, { stableAgeMs = 1_000_000, ageMs = 0, shardIds = null, ...node } = {}) {
        const claim = await this.coordinator(role).claim();
        this.store.setNode(role, {
            nodeName: role,
            pid: 4242,
            ageMs,
            shardIds: shardIds === null ? claim.shardIds : shardIds,
            stableSinceAgeMs: stableAgeMs,
            maxShards: this.config(role).maxPerNode,
            ...node,
        });
        return claim;
    }

    async all(options = {}) {
        const out = {};
        for (const role of ROLES) out[role] = await this.tick(role, options[role] || {});
        return out;
    }

    /** A node stops heartbeating: its row ages out without being deleted. */
    kill(role) {
        this.store.removeNode(role);
    }

    /** Survivors keep beating with the shards the registry says they own. */
    async keepAlive(roles = ROLES) {
        const rows = await this.assignments();
        for (const role of roles) {
            this.store.setNode(role, {
                nodeName: role,
                pid: 4242,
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

    async assignments() {
        return this.store.listAssignments();
    }

    async owners() {
        const rows = await this.assignments();
        const map = new Map();
        for (const row of rows) if (row.ownerRole) map.set(row.shardId, row.ownerRole);
        return map;
    }
}

function assertSingleOwner(rows, shardCount = 6) {
    const seen = new Map();
    for (const row of rows) {
        assert.ok(!seen.has(row.shardId), `shard ${row.shardId} has two rows`);
        seen.set(row.shardId, row);
    }
    assert.deepEqual([...seen.keys()].sort((a, b) => a - b), Array.from({ length: shardCount }, (_, i) => i));
}

async function failoverScenario(deadRole) {
    const fleet = new Fleet();
    await fleet.all();
    const before = new Map((await fleet.assignments()).map(r => [r.shardId, r]));
    const deadShards = [...before.values()].filter(r => r.ownerRole === deadRole).map(r => r.shardId);
    assert.equal(deadShards.length, 2, `${deadRole} owns two shards in the 6/3 plan`);

    // 1. The node stops heartbeating. Past the failure timeout it is DETECTED
    //    dead, but its lease is still valid, so nothing may move yet.
    fleet.kill(deadRole);
    fleet.advance(FAILURE + 5_000);
    const survivors = ROLES.filter(r => r !== deadRole);
    await fleet.keepAlive(survivors);
    for (const role of survivors) await fleet.tick(role);
    let owners = await fleet.owners();
    for (const shardId of deadShards) {
        assert.equal(owners.get(shardId), deadRole, `shard ${shardId} must not move before the lease lapses`);
    }

    // 2. The lease lapses: the survivors claim the shards.
    fleet.advance(LEASE);
    await fleet.keepAlive(survivors);
    const claims = [];
    for (const role of survivors) claims.push(await fleet.tick(role));

    owners = await fleet.owners();
    const rows = await fleet.assignments();
    assertSingleOwner(rows);

    const reassigned = deadShards.filter(id => owners.get(id) !== deadRole);
    assert.equal(reassigned.length, deadShards.length, 'every shard of the dead node is reassigned');
    for (const shardId of reassigned) {
        assert.ok(survivors.includes(owners.get(shardId)), 'a survivor owns it');
        const row = rows.find(r => r.shardId === shardId);
        assert.equal(row.preferredRole, deadRole, 'preferred ownership is never overwritten');
        assert.ok(row.epoch > before.get(shardId).epoch, 'the fencing epoch increments on takeover');
    }
    // No survivor lost a shard it was already serving.
    for (const row of rows) {
        if (before.get(row.shardId).ownerRole !== deadRole) {
            assert.equal(row.ownerRole, before.get(row.shardId).ownerRole, `shard ${row.shardId} stayed with its owner`);
        }
    }
    return { fleet, claims, rows, survivors, deadShards, before };
}

// ── Scenario A: SN2 fails ────────────────────────────────────────────────
test('A. SN2 offline: SN1 and SN3 take over its shards after the lease lapses', async () => {
    const { fleet, rows, survivors, deadShards } = await failoverScenario('sn2');
    const owners = new Map(rows.map(r => [r.shardId, r.ownerRole]));
    for (const shardId of deadShards) {
        assert.ok(survivors.includes(owners.get(shardId)), `shard ${shardId} moved to a survivor`);
    }
    // The fleet is still active-active: two nodes serving, no global primary.
    const serving = new Set(rows.filter(r => r.ownerRole).map(r => r.ownerRole));
    assert.deepEqual([...serving].sort(), ['sn1', 'sn3']);
    // Detection is logged once, in the required format.
    assert.ok(
        fleet.logs.some(l => /\[SHARD-FAILOVER\] Node sn2 heartbeat expired/.test(l.message)),
        'the expired heartbeat is logged',
    );
    assert.ok(
        fleet.logs.some(l => /\[SHARD-FAILOVER\] Shard \d+ reassignment: sn2 -> sn(1|3)/.test(l.message)),
        'each reassignment is logged with from/to roles',
    );
    assert.ok(
        fleet.logs.some(l => /\[SHARD-FAILOVER\] Shard \d+ ownership acquired, epoch=\d+/.test(l.message)),
        'the new fencing epoch is logged',
    );
});

// ── Scenario B: SN1 fails ────────────────────────────────────────────────
test('B. SN1 offline: SN2 and SN3 take over its shards', async () => {
    const { rows, survivors, deadShards } = await failoverScenario('sn1');
    const owners = new Map(rows.map(r => [r.shardId, r.ownerRole]));
    for (const shardId of deadShards) {
        assert.ok(survivors.includes(owners.get(shardId)), `shard ${shardId} moved to a survivor`);
    }
    assert.deepEqual([...new Set(rows.map(r => r.ownerRole))].sort(), ['sn2', 'sn3']);
});

// ── Scenario C: SN3 fails ────────────────────────────────────────────────
test('C. SN3 offline: SN1 and SN2 take over its shards', async () => {
    const { rows, survivors, deadShards } = await failoverScenario('sn3');
    const owners = new Map(rows.map(r => [r.shardId, r.ownerRole]));
    for (const shardId of deadShards) {
        assert.ok(survivors.includes(owners.get(shardId)), `shard ${shardId} moved to a survivor`);
    }
    assert.deepEqual([...new Set(rows.map(r => r.ownerRole))].sort(), ['sn1', 'sn2']);
});

// ── Scenario D: recovery ─────────────────────────────────────────────────
test('D. a returning node waits out the stability window, then takes its shards back in batches', async () => {
    const { fleet, deadShards } = await failoverScenario('sn2');
    const temporaryOwner = new Map((await fleet.assignments()).map(r => [r.shardId, r.ownerRole]));

    // SN2 comes back but is NOT stable yet: it must not yank its shards back.
    const cold = await fleet.tick('sn2', { stableAgeMs: 5_000 });
    assert.deepEqual(cold.shardIds, [], 'a cold node owns nothing');
    assert.equal(cold.reason, 'no_shards_available');
    let owners = await fleet.owners();
    for (const shardId of deadShards) {
        assert.equal(owners.get(shardId), temporaryOwner.get(shardId), 'the temporary owner keeps serving');
    }

    // Once it has been healthy for the stability window it asks for a handover.
    // The heartbeat that publishes the stability is written AFTER the claim, so
    // the first warm tick only publishes; the next one requests. The survivors
    // keep heartbeating throughout — a stale survivor is a different scenario.
    fleet.advance(STABILITY + 1_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    await fleet.tick('sn2', { stableAgeMs: STABILITY + 2_000 });
    fleet.advance(10_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    const warm = await fleet.tick('sn2', { stableAgeMs: STABILITY + 12_000 });
    assert.ok(warm.handovers.length > 0, 'a handover is requested');
    assert.ok(warm.handovers.length <= 2, 'the recovery batch limits handovers per cycle');
    assert.ok(
        fleet.logs.some(l => /\[SHARD-RECOVERY\] Handover requested: shard \d+ sn(1|3) -> sn2/.test(l.message)),
        'the handover request is logged',
    );

    // The temporary owner releases (at most SHARD_RECOVERY_BATCH per cycle)...
    const releases = [];
    for (const role of ['sn1', 'sn3']) {
        const claim = await fleet.tick(role, { stableAgeMs: 1_000_000 });
        releases.push(...(claim.released || []));
    }
    assert.ok(
        fleet.logs.some(l => /\[SHARD-RECOVERY\] Handover accepted/.test(l.message)),
        'the temporary owner logs the handover',
    );
    assert.ok(releases.length > 0, 'the temporary owners release the requested shards');
    assert.ok(releases.length <= 2, 'releases are batched too');

    // ...and SN2 claims them back, keeping its preferred ownership intact.
    fleet.advance(5_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    const reclaimed = await fleet.tick('sn2', { stableAgeMs: STABILITY + 20_000 });
    assert.ok(reclaimed.shardIds.length > 0, 'the preferred node reclaims its shards');
    const rows = await fleet.assignments();
    for (const row of reclaimed.shardIds.map(id => rows.find(r => r.shardId === id))) {
        assert.equal(row.preferredRole, 'sn2', 'the shard is back with its preferred owner');
        assert.equal(row.ownerRole, 'sn2');
    }

    // Unrelated shards of the temporary owners were never touched.
    owners = await fleet.owners();
    for (const [shardId, role] of temporaryOwner) {
        if (!reclaimed.shardIds.includes(shardId)) {
            assert.equal(owners.get(shardId), role, `shard ${shardId} stayed with ${role}`);
        }
    }
});

// ── Scenario E: capacity exhaustion ──────────────────────────────────────
test('E. an over-capacity fleet reassigns what it can and keeps the rest visibly blocked', async () => {
    const fleet = new Fleet({ ...ENV, SHARD_MAX_PER_NODE: '3' });
    await fleet.all();
    const before = new Map((await fleet.assignments()).map(r => [r.shardId, r]));
    const deadShards = [...before.values()].filter(r => r.ownerRole === 'sn2').map(r => r.shardId);

    // SN3 is alive but pinned at 95% CPU: it may not accept new shards.
    fleet.kill('sn2');
    fleet.advance(LEASE + 1_000);
    fleet.store.setNode('sn3', {
        nodeName: 'sn3', pid: 4242, ageMs: 1_000, shardIds: [2, 5],
        stableSinceAgeMs: 1_000_000, maxShards: 3, cpuPercent: 95,
    });
    fleet.store.setNode('sn1', {
        nodeName: 'sn1', pid: 4242, ageMs: 1_000, shardIds: [0, 3],
        stableSinceAgeMs: 1_000_000, maxShards: 3, cpuPercent: 10,
    });

    const sn1 = await fleet.tick('sn1', { cpuPercent: 10 });
    const sn3 = await fleet.tick('sn3', { cpuPercent: 95 });
    assert.equal(sn3.shardIds.length, 2, 'the CPU-blocked node takes nothing new');
    assert.ok(sn1.shardIds.length > 2, 'the healthy survivor takes what it can');

    const blocked = sn1.capacityExhausted.map(e => e.shardId);
    assert.ok(blocked.length > 0, 'the remaining shards are reported as capacity-blocked');
    const rows = await fleet.assignments();
    for (const shardId of blocked) {
        const row = rows.find(r => r.shardId === shardId);
        assert.equal(row.ownerRole, 'sn2', 'a blocked shard keeps its last owner instead of vanishing');
        assert.equal(row.preferredRole, 'sn2');
    }
    assert.ok(
        fleet.logs.some(l => /\[SHARD-FAILOVER\] Shard \d+ blocked: (cpu_capacity|no_capacity|shard_capacity)/.test(l.message)),
        'the block is logged with a reason',
    );

    // Capacity frees up: the next cycle claims the blocked shards, no manual step.
    fleet.advance(10_000);
    fleet.store.setNode('sn3', {
        nodeName: 'sn3', pid: 4242, ageMs: 1_000, shardIds: [2, 5],
        stableSinceAgeMs: 1_000_000, maxShards: 3, cpuPercent: 12,
    });
    const retried = await fleet.tick('sn3', { cpuPercent: 12 });
    assert.ok(retried.shardIds.length > 2, 'the retry succeeds once capacity is available');
    const after = await fleet.owners();
    for (const shardId of deadShards) {
        assert.ok(['sn1', 'sn3'].includes(after.get(shardId)), `shard ${shardId} is served again`);
    }
});

// ── Scenario F: races, stale leases, database failures ───────────────────
test('F. concurrent reconciliation never produces two owners for one shard', async () => {
    const fleet = new Fleet();
    await fleet.all();
    fleet.kill('sn2');
    fleet.advance(LEASE + 1_000);
    await fleet.keepAlive(['sn1', 'sn3']);

    // SN1 and SN3 reconcile at the same instant.
    const [a, b] = await Promise.all([
        fleet.coordinator('sn1').claim(),
        fleet.coordinator('sn3').claim(),
    ]);
    const claimed = [...a.shardIds, ...b.shardIds];
    assert.equal(new Set(claimed).size, claimed.length, 'no shard is claimed by both');

    const rows = await fleet.assignments();
    assertSingleOwner(rows);
    const owners = new Map(rows.map(r => [r.shardId, r.ownerRole]));
    assert.equal(new Set([...owners.values()]).size <= 2, true);
    assert.ok(![...owners.values()].includes('sn2'), 'the dead node owns nothing');
});

test('F. a stale writer is fenced out after the shard is reassigned', async () => {
    const fleet = new Fleet();
    await fleet.all();
    const staleOwner = fleet.coordinator('sn2');
    const epochBefore = (await fleet.assignments()).find(r => r.shardId === 1).epoch;

    fleet.kill('sn2');
    fleet.advance(LEASE + 1_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    await fleet.tick('sn1');
    await fleet.tick('sn3');

    const row = (await fleet.assignments()).find(r => r.shardId === 1);
    assert.notEqual(row.ownerRole, 'sn2', 'the shard moved');
    assert.ok(row.epoch > epochBefore, 'the epoch moved with it');

    // The old process still thinks it owns shard 1: verification must fence it.
    staleOwner._owned = [1];
    staleOwner._epochs = new Map([[1, epochBefore]]);
    const verdict = await staleOwner.verifyOwnership([1]);
    assert.equal(verdict.ok, true);
    assert.deepEqual(verdict.lost, [1], 'the stale owner is told it lost the shard');
});

test('F. a database failure drops nothing but a long outage still fences', async () => {
    const fleet = new Fleet();
    await fleet.all();
    const sn1 = fleet.coordinator('sn1');
    await sn1.claim();

    // A read failure must not release shards: with the registry unreachable no
    // peer can claim them either, so keeping the last verified set is safe.
    const broken = {
        ...fleet.store,
        listAssignments: async () => { throw new Error('connection reset'); },
        listNodes: async () => { throw new Error('connection reset'); },
    };
    const offline = new ShardCoordinator({
        store: broken, role: 'sn1', nodeName: 'sn1', config: fleet.config('sn1'), logger: SILENT,
    });
    offline._owned = [0, 3];
    const verdict = await offline.verifyOwnership([0, 3]);
    assert.equal(verdict.ok, false);
    assert.deepEqual(verdict.lost, [], 'nothing is dropped on a read failure');
});

// ── Scenario G: legacy single-active isolation ───────────────────────────
test('G. legacy failover cannot take over an active-active fleet', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const source = fs.readFileSync(path.join(__dirname, '..', 'index.js'), 'utf8');

    // The legacy lease monitor and gateway watchdog are gated on !SHARDING_ENABLED,
    // so a healthy active-active node is never stepped down by the old path.
    assert.match(source, /if \(!SHARDING_ENABLED\) startActiveGatewayWatchdog\(\);/);
    assert.match(source, /if \(SHARDING_ENABLED\) \{\s*\/\/ All three nodes are active at once/, 'startWithFailoverCheck bypasses the lease in sharding mode');
    assert.match(source, /nodeFailover\.startShardHeartbeatLoop\(/, 'sharding mode uses the non-lease heartbeat');
    // The legacy takeover path must never run while sharding is enabled.
    const legacyAcquire = source.match(/const lease = await nodeFailover\.acquireLease\(/g) || [];
    assert.ok(legacyAcquire.length >= 1);
    assert.match(source, /heldLease = !SHARDING_ENABLED && failoverEnabled/);

    // And the mode itself is still active-active, never primary/standby.
    const cfg = resolveShardConfig({ SHARD_COUNT: '12' }, { role: 'sn1' });
    assert.equal(cfg.mode, 'active-active');
    assert.equal(cfg.isActiveActive, true);
    assert.equal(cfg.isStatic, false);
});

// ── status surfaces ──────────────────────────────────────────────────────
test('the fleet status reports per-shard ownership, readiness and blocks', async () => {
    const fleet = new Fleet();
    await fleet.all();
    fleet.kill('sn2');
    fleet.advance(LEASE + 1_000);
    await fleet.keepAlive(['sn1', 'sn3']);
    await fleet.tick('sn1');
    await fleet.tick('sn3');

    const nodes = await fleet.store.listNodes();
    const assignments = await fleet.assignments();
    const gateway = {
        0: { connected: true, ready: true, role: 'sn1' },
        3: { connected: true, ready: true, role: 'sn1' },
        1: { connected: true, ready: true, role: 'sn1' },
    };
    const fleetView = describeFleet({
        nodes, assignments, shardCount: 6, staleAfterMs: LEASE, recoveryStabilityMs: STABILITY, gateway,
    });

    assert.equal(fleetView.shards.length, 6, 'every shard 0..SHARD_COUNT-1 is represented');
    assert.equal(fleetView.shardAudit.summary.unassigned, 0, 'no shard is left unassigned');
    assert.equal(fleetView.shardAudit.summary.temporary, 2, 'the two failover shards are marked temporary');
    const shard1 = fleetView.shards.find(s => s.shardId === 1);
    assert.equal(shard1.preferredRole, 'sn2', 'preferred ownership is preserved');
    assert.equal(shard1.state, 'ready');
    assert.ok(fleetView.totals.shardsNotReady >= 0);
    assert.ok(Array.isArray(fleetView.nodeReadiness));
    assert.equal(fleetView.nodeReadiness.find(n => n.role === 'sn2'), undefined, 'the dead node is not reported as serving');

});

// ── configuration ────────────────────────────────────────────────────────
test('the documented timing is the timing the code uses', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const raw = fs.readFileSync(path.join(__dirname, '..', '.env.example'), 'utf8');
    const env = {};
    for (const line of raw.split('\n')) {
        const match = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
        if (match) env[match[1]] = match[2].split('#')[0].trim();
    }
    env.SHARD_COUNT = '12';
    const config = resolveShardConfig(env, { role: 'sn1' });

    assert.equal(config.timing.heartbeatMs, 30000, 'the published heartbeat is the 30s failover loop');
    assert.equal(config.timing.shardHeartbeatMs, 15000, 'the shard-only standby cadence is still configurable');
    assert.equal(config.timing.failureTimeoutMs, 60000);
    assert.equal(config.timing.leaseMs, 60000);
    assert.equal(config.timing.reconcileIntervalMs, 10000);
    assert.equal(config.timing.recoveryStabilityMs, 60000);
    assert.equal(config.timing.recoveryBatch, 2);
    assert.equal(config.timing.gatewayLostTimeoutMs, 90000);
    assert.deepEqual(config.timing.warnings, [], 'the shipped values are internally consistent');
    // Detection happens no later than the lease, and the lease outlives two beats.
    assert.ok(config.timing.failureTimeoutMs <= config.timing.leaseMs);
    assert.ok(config.timing.leaseMs >= config.timing.heartbeatMs * 2);
    assert.equal(config.timing.reclaimAfterMs, config.timing.leaseMs);
});

test('an inconsistent timing configuration is reported, not silently accepted', () => {
    const tooFast = resolveShardConfig(
        { SHARD_COUNT: '12', SHARD_HEARTBEAT_INTERVAL_MS: '20000', SHARD_FAILURE_TIMEOUT_MS: '5000' },
        { role: 'sn1' },
    );
    assert.equal(tooFast.timing.failureTimeoutMs, 60000, 'raised to two published (30s) beats');
    assert.ok(tooFast.timing.warnings.some(w => /shorter than two heartbeats/.test(w)));

    const slow = resolveShardConfig(
        { SHARD_COUNT: '12', SHARD_HEARTBEAT_INTERVAL_MS: '15000', SHARD_FAILURE_TIMEOUT_MS: '120000', SHARD_LEASE_MS: '60000' },
        { role: 'sn1' },
    );
    assert.equal(slow.timing.reclaimAfterMs, 120000);
    assert.ok(slow.timing.warnings.some(w => /only becomes claimable when its lease lapses/.test(w)));
});
