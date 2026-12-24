/**
 * CPU-safe sharding: degraded failover, bounded recovery, cheap reconciliation
 * and close-code-aware ownership.
 *
 * These are regression tests for the production failure where every node sat
 * near its CPU limit, a node stopped, and the survivors refused its shards —
 * so failover never completed. They also pin the query-count reduction and the
 * reconnect-churn fix.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const { resolveShardConfig } = require('../utils/sharding/config');
const { ShardCoordinator, MemoryShardStore } = require('../utils/sharding/coordinator');
const { planFleet, classifyNode } = require('../utils/sharding/fleetPlan');
const { createShardRuntime } = require('../utils/sharding/runtime');
const closeCodes = require('../utils/sharding/closeCodes');

const SILENT = { log() {}, warn() {}, error() {} };

const ENV = {
    SHARD_COUNT: '6',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_LEASE_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    SHARD_FAILURE_TIMEOUT_MS: '90000',
    SHARD_RECOVERY_STABILITY_MS: '60000',
    SHARD_RECOVERY_BATCH: '2',
};

/** A MemoryShardStore that counts the reads/writes the fleet pays for. */
class CountingStore extends MemoryShardStore {
    constructor(opts = {}) {
        super(opts);
        this.counts = { listAssignments: 0, listNodes: 0, renew: 0, claim: 0, release: 0 };
    }
    resetCounts() {
        for (const key of Object.keys(this.counts)) this.counts[key] = 0;
    }
    async listAssignments() {
        this.counts.listAssignments++;
        return super.listAssignments();
    }
    async listNodes() {
        this.counts.listNodes++;
        return super.listNodes();
    }
    async renew(ids, opts) {
        this.counts.renew++;
        return super.renew(ids, opts);
    }
    async claim(id, opts) {
        this.counts.claim++;
        return super.claim(id, opts);
    }
    async release(ids, opts) {
        this.counts.release++;
        return super.release(ids, opts);
    }
}

function makeFleet(env = ENV) {
    const clock = { now: 1_000_000 };
    const store = new CountingStore({ now: () => clock.now });
    const coordinators = new Map();
    for (const role of ['sn1', 'sn2', 'sn3']) {
        coordinators.set(role, new ShardCoordinator({
            store, role, nodeName: role, config: resolveShardConfig(env, { role }), logger: SILENT,
        }));
    }
    return { clock, store, coordinators, env };
}

function nodeRow(role, { ageMs = 1000, shardIds = null, cpuPercent = null, ramMB = null, ramTotalMB = null, stableAgeMs = 1_000_000, maxShards = 6 } = {}) {
    return { role, nodeName: role, ageMs, shardIds, cpuPercent, ramMB, ramTotalMB, stableSinceAgeMs: stableAgeMs, maxShards };
}

async function claimAndPublish(fleet, role, opts = {}) {
    const claim = await fleet.coordinators.get(role).claim();
    const rows = await fleet.store.listAssignments();
    fleet.store.setNode(role, nodeRow(role, {
        shardIds: opts.shardIds === undefined ? claim.shardIds : opts.shardIds,
        ...opts,
    }));
    return claim;
}

// ── 1. close-code classification ─────────────────────────────────────────
test('close codes: fatal and graceful release, everything else is recoverable', () => {
    for (const code of [4004, 4010, 4011, 4012, 4013, 4014]) {
        assert.equal(closeCodes.isFatalCloseCode(code), true, `${code} is fatal`);
        assert.equal(closeCodes.shouldReleaseOwnership(code), true, `${code} releases`);
    }
    for (const code of [1000, 1001]) {
        assert.equal(closeCodes.isGracefulCloseCode(code), true, `${code} is graceful`);
        assert.equal(closeCodes.shouldReleaseOwnership(code), true, `${code} releases`);
    }
    for (const code of [4000, 4001, 4003, 4008, 4009, 1006, 1011, 1015, 'unknown', null]) {
        assert.equal(closeCodes.shouldReleaseOwnership(code), false, `${code} is recoverable`);
        assert.equal(closeCodes.isRecoverableCloseCode(code), true);
    }
});

// ── 2. transient disconnects keep ownership (no release/adopt churn) ─────
test('a recoverable disconnect keeps ownership; a fatal one releases it', async () => {
    const store = new CountingStore({ now: () => 1_000_000 });
    const gateway = {
        supports: () => true,
        apply: async () => ({ supported: true, added: [], removed: [], current: [0, 3], errors: [] }),
        remove: async () => ({ ok: true }),
    };
    const client = { options: {}, ws: { shards: new Map() } };
    const rt = createShardRuntime({ env: ENV, store, logger: SILENT, client, gateway });
    const claim = await rt.claim();
    assert.deepEqual(claim.shardIds, [0, 3]);
    store.setNode('sn1', nodeRow('sn1', { shardIds: claim.shardIds, ageMs: 0 }));

    // A rate-limit / session-timeout reconnect: discord.js handles it. The node
    // must not hand the shard away.
    let outcome = await rt.noteShardDisconnect(0, 4008);
    assert.equal(outcome.released, false);
    assert.deepEqual(rt.shardIds, [0, 3], 'ownership retained on a recoverable close');
    assert.ok(!store.events.some(e => e.type === 'shard_failure' && e.shardId === 0), 'no release event');

    // Repeated failures inside the window eventually release it for a peer.
    const cfg = rt.config;
    outcome = await rt.noteShardDisconnect(0, 4008);
    assert.equal(outcome.attempts, 2);
    outcome = await rt.noteShardDisconnect(0, 4009);
    assert.equal(outcome.attempts >= cfg.disconnectFailureThreshold, true);
    assert.equal(outcome.released, true, 'released after the failure threshold');
    assert.deepEqual(rt.shardIds, [3]);

    // A fatal code releases immediately.
    outcome = await rt.noteShardDisconnect(3, 4004);
    assert.equal(outcome.released, true);
    assert.deepEqual(rt.shardIds, []);
});

// ── 3. degraded failover when the whole fleet is above its CPU threshold ──
test('survivors above the CPU threshold still take a dead node\'s shards', async () => {
    const fleet = makeFleet();
    for (const role of ['sn1', 'sn2', 'sn3']) await claimAndPublish(fleet, role);

    // sn3 dies. Advance past the lease AND the degraded grace window so the
    // rescue path is allowed (an immediate spike must not migrate work).
    fleet.store.removeNode('sn3');
    fleet.clock.now += 120_000 + 90_000;
    // sn1 and sn2 are ALIVE but running hot (> SHARD_MAX_CPU_PCT=85 and > RAM).
    fleet.store.setNode('sn1', nodeRow('sn1', { shardIds: [0, 3], cpuPercent: 96, ramMB: 950, ramTotalMB: 1000 }));
    fleet.store.setNode('sn2', nodeRow('sn2', { shardIds: [1, 4], cpuPercent: 97, ramMB: 960, ramTotalMB: 1000 }));

    let sawDegraded = false;
    for (let i = 0; i < 4; i++) {
        fleet.clock.now += 10_000; // let the claimable-for clock keep growing
        const sn1 = await fleet.coordinators.get('sn1').claim();
        const sn2 = await fleet.coordinators.get('sn2').claim();
        sawDegraded = sawDegraded || sn1.degradedTakeovers.length > 0 || sn2.degradedTakeovers.length > 0;

        // Re-publish what each node now serves, still hot.
        const rows = await fleet.store.listAssignments();
        fleet.store.setNode('sn1', nodeRow('sn1', { shardIds: rows.filter(r => r.ownerRole === 'sn1').map(r => r.shardId), cpuPercent: 96, ramMB: 950, ramTotalMB: 1000 }));
        fleet.store.setNode('sn2', nodeRow('sn2', { shardIds: rows.filter(r => r.ownerRole === 'sn2').map(r => r.shardId), cpuPercent: 97, ramMB: 960, ramTotalMB: 1000 }));
    }

    const rows = await fleet.store.listAssignments();
    const owners = new Map(rows.filter(r => r.ownerRole).map(r => [r.shardId, r.ownerRole]));
    assert.deepEqual([...owners.keys()].sort((a, b) => a - b), [0, 1, 2, 3, 4, 5], 'every shard is served');
    assert.equal(new Set(owners.values()).size <= 2, true, 'only the two survivors own shards');
    assert.ok(sawDegraded, 'the takeover was reported as degraded, not silently dropped');
    // Hard cap (maxPerNode = SHARD_COUNT = 6) was respected.
    assert.ok(rows.filter(r => r.ownerRole === 'sn1').length <= 6);
    assert.ok(rows.filter(r => r.ownerRole === 'sn2').length <= 6);
});

// ── 4. a hard shard cap is still never exceeded ──────────────────────────
test('degraded takeover never exceeds SHARD_MAX_PER_NODE', async () => {
    const fleet = makeFleet({ ...ENV, SHARD_MAX_PER_NODE: '2' });
    for (const role of ['sn1', 'sn2', 'sn3']) await claimAndPublish(fleet, role);

    fleet.store.removeNode('sn2');
    fleet.store.removeNode('sn3');
    fleet.clock.now += 120_000;
    fleet.store.setNode('sn1', nodeRow('sn1', { shardIds: [0, 3], cpuPercent: 99, ramMB: 999, ramTotalMB: 1000, maxShards: 2 }));

    const claim = await fleet.coordinators.get('sn1').claim();
    assert.deepEqual(claim.shardIds, [0, 3], 'sn1 keeps its own shards and takes no more');
    assert.ok(claim.capacityExhausted.length > 0, 'the shards it cannot take are reported, not hidden');
    const rows = await fleet.store.listAssignments();
    assert.equal(rows.filter(r => r.ownerRole === 'sn1').length, 2, 'hard cap respected');
});

// ── 5. existing healthy shards are never churned ─────────────────────────
test('a healthy owner keeps its shards even while the fleet is hot', async () => {
    const plan = { plan: { sn1: [0, 1], sn2: [2, 3], sn3: [4, 5] }, order: ['sn1', 'sn2', 'sn3'], shardCount: 6 };
    const cfg = resolveShardConfig(ENV, { role: 'sn1' });
    const assignments = [
        { shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', ageMs: 1000, epoch: 1 },
        { shardId: 1, ownerRole: 'sn1', preferredRole: 'sn1', ageMs: 1000, epoch: 1 },
        { shardId: 2, ownerRole: 'sn2', preferredRole: 'sn2', ageMs: 1000, epoch: 1 },
        { shardId: 3, ownerRole: 'sn2', preferredRole: 'sn2', ageMs: 1000, epoch: 1 },
        { shardId: 4, ownerRole: 'sn3', preferredRole: 'sn3', ageMs: 1000, epoch: 1 },
        { shardId: 5, ownerRole: 'sn3', preferredRole: 'sn3', ageMs: 1000, epoch: 1 },
    ];
    const hot = (role, shardIds) => nodeRow(role, { shardIds, cpuPercent: 95, ramMB: 950, ramTotalMB: 1000 });
    const nodes = [hot('sn1', [0, 1]), hot('sn2', [2, 3]), hot('sn3', [4, 5])];
    const fleet = planFleet({ assignments, nodes, plan, config: cfg });
    for (const shardId of [0, 1, 2, 3, 4, 5]) {
        assert.equal(fleet.targets.get(shardId), assignments[shardId].ownerRole, `shard ${shardId} stays put`);
    }
    assert.deepEqual(fleet.failovers, []);
    assert.deepEqual(fleet.degradedTakeovers, []);
});

// ── 6. recovery waits for capacity; it never preempts a hot survivor ─────
test('a returning preferred node above its CPU threshold does not reclaim', async () => {
    const fleet = makeFleet();
    for (const role of ['sn1', 'sn2', 'sn3']) await claimAndPublish(fleet, role);

    fleet.store.removeNode('sn3');
    fleet.clock.now += 120_000;
    fleet.store.setNode('sn1', nodeRow('sn1', { shardIds: [0, 3], cpuPercent: 40 }));
    fleet.store.setNode('sn2', nodeRow('sn2', { shardIds: [1, 4], cpuPercent: 40 }));
    for (let i = 0; i < 3; i++) {
        await fleet.coordinators.get('sn1').claim();
        await fleet.coordinators.get('sn2').claim();
        const rows = await fleet.store.listAssignments();
        fleet.store.setNode('sn1', nodeRow('sn1', { shardIds: rows.filter(r => r.ownerRole === 'sn1').map(r => r.shardId), cpuPercent: 40 }));
        fleet.store.setNode('sn2', nodeRow('sn2', { shardIds: rows.filter(r => r.ownerRole === 'sn2').map(r => r.shardId), cpuPercent: 40 }));
    }
    const before = await fleet.store.listAssignments();
    const sn2Held = before.filter(r => r.ownerRole === 'sn2').map(r => r.shardId);
    assert.ok(sn2Held.length >= 3, 'a survivor is covering the failed node');

    // sn3 returns, stable — but it is running hot.
    for (let i = 0; i < 4; i++) {
        fleet.store.setNode('sn3', nodeRow('sn3', { shardIds: [], cpuPercent: 95, ramMB: 950, ramTotalMB: 1000, stableAgeMs: 120_000 }));
        await fleet.coordinators.get('sn3').claim();
        await fleet.coordinators.get('sn1').claim();
        await fleet.coordinators.get('sn2').claim();
    }
    const after = await fleet.store.listAssignments();
    assert.deepEqual(
        after.filter(r => r.ownerRole === 'sn3').map(r => r.shardId),
        [],
        'a hot, returning node does not pull shards back (recovery resumes when capacity is available)',
    );
    const owners = after.filter(r => r.ownerRole);
    assert.equal(new Set(owners.map(r => r.shardId)).size, owners.length, 'still exactly one owner per shard');
});

// ── 7. claim reuses a provided snapshot (no extra registry reads) ────────
test('claim({ snapshot }) does not read the registry again', async () => {
    const fleet = makeFleet();
    await claimAndPublish(fleet, 'sn1');
    await claimAndPublish(fleet, 'sn2');
    await claimAndPublish(fleet, 'sn3');

    const coordinator = fleet.coordinators.get('sn1');
    const snapshot = await coordinator.loadSnapshot();
    fleet.store.resetCounts();
    await coordinator.claim({ snapshot });
    assert.equal(fleet.store.counts.listAssignments, 0, 'no listAssignments call');
    assert.equal(fleet.store.counts.listNodes, 0, 'no listNodes call');
});

// ── 8. runtime: one snapshot per full tick, renew-only on a cheap tick ──
test('a full reconcile reads the registry once and a cheap tick only renews', async () => {
    const store = new CountingStore({ now: () => 1_000_000 });
    const gateway = {
        supports: () => true,
        apply: async (desired) => ({ supported: true, added: [], removed: [], current: desired, errors: [] }),
        remove: async () => ({ ok: true }),
    };
    const shard = { id: 0, status: 0 };
    const client = { options: {}, ws: { shards: new Map([[0, shard], [3, { id: 3, status: 0 }]]) } };
    const rt = createShardRuntime({ env: ENV, store, logger: SILENT, client, gateway });
    const claim = await rt.claim();
    assert.deepEqual(claim.shardIds, [0, 3]);
    store.setNode('sn1', nodeRow('sn1', { shardIds: claim.shardIds, ageMs: 0 }));
    store.setNode('sn2', nodeRow('sn2', { shardIds: [1, 4], ageMs: 0 }));
    store.setNode('sn3', nodeRow('sn3', { shardIds: [2, 5], ageMs: 0 }));

    store.resetCounts();
    await rt.reconcile({ target: client, full: true });
    assert.equal(store.counts.listAssignments, 1, 'one assignments read per full tick');
    assert.equal(store.counts.listNodes, 1, 'one nodes read per full tick');
    assert.equal(store.counts.renew, 1, 'lease renewed once');

    store.resetCounts();
    await rt.reconcile({ target: client, full: false });
    assert.equal(store.counts.listAssignments, 0, 'cheap tick does no assignments read');
    assert.equal(store.counts.listNodes, 0, 'cheap tick does no nodes read');
    // The full tick already renewed, so a cheap tick inside the renew interval
    // performs no database work at all.
    assert.equal(store.counts.renew, 0, 'no redundant renew inside the renew interval');
    assert.deepEqual(rt.shardIds, [0, 3], 'ownership unchanged by a cheap tick');
});

// ── 9. CPU sampling is stable across rapid reads (no false spike) ────────
test('cpuPercent reuses the last sample inside its minimum window', async () => {
    const store = new CountingStore();
    const client = { options: {}, ws: { shards: new Map() } };
    const rt = createShardRuntime({ env: ENV, store, logger: SILENT, client });
    const first = rt.telemetry(client);
    const second = rt.telemetry(client);
    assert.ok(first && first.cpuPercent != null);
    assert.equal(second.cpuPercent, first.cpuPercent, 'two reads in the same window agree');
});

// ── 10. config exposes the new knobs with safe defaults ──────────────────
test('config defaults bound polling, reconnect churn and GC pressure', () => {
    const cfg = resolveShardConfig({ SHARD_COUNT: '8' }, { role: 'sn1' });
    assert.equal(cfg.reconcileIntervalMs, 10000);
    assert.equal(cfg.fullReconcileIntervalMs, 30000);
    assert.ok(cfg.fullReconcileIntervalMs >= cfg.reconcileIntervalMs);
    assert.equal(cfg.disconnectFailureThreshold, 3);
    assert.ok(cfg.disconnectFailureWindowMs >= cfg.leaseMs);

    const overridden = resolveShardConfig(
        { SHARD_COUNT: '8', SHARD_FULL_RECONCILE_INTERVAL_MS: '45000', SHARD_RECONNECT_FAILURE_THRESHOLD: '5' },
        { role: 'sn1' },
    );
    assert.equal(overridden.fullReconcileIntervalMs, 45000);
    assert.equal(overridden.disconnectFailureThreshold, 5);
});

// ── 11. classifyNode separates soft capacity from the hard shard cap ────
test('classifyNode: soft CPU pressure is degradedEligible, the hard cap is not', () => {
    const cfg = resolveShardConfig(ENV, { role: 'sn1' });
    const hot = classifyNode(nodeRow('sn1', { shardIds: [0], cpuPercent: 96, maxShards: 6 }), cfg);
    assert.equal(hot.alive, true);
    assert.equal(hot.accepting, false, 'over the soft CPU threshold');
    assert.equal(hot.degradedEligible, true, 'but eligible for a degraded takeover');
    assert.equal(hot.overCapacity, true);
    assert.equal(hot.overShards, false);

    const full = classifyNode(nodeRow('sn1', { shardIds: [0, 1, 2, 3, 4, 5], cpuPercent: 10, maxShards: 6 }), cfg);
    assert.equal(full.accepting, false, 'at the hard cap');
    assert.equal(full.degradedEligible, false, 'the hard cap is never exceeded');
    assert.equal(full.overShards, true);

    const dead = classifyNode(nodeRow('sn1', { ageMs: 999999, cpuPercent: 5 }), cfg);
    assert.equal(dead.alive, false);
    assert.equal(dead.degradedEligible, false, 'a dead node is never a degraded target');
});

// ── 12. the degraded grace window is what separates a spike from an outage ─
test('degraded takeover waits out the grace window, then rescues the shard', () => {
    const cfg = resolveShardConfig(ENV, { role: 'sn1' });
    const plan = { plan: { sn1: [0], sn2: [1] }, order: ['sn1', 'sn2'], shardCount: 2 };
    const assignmentsFor = (ageMs) => ([
        { shardId: 0, ownerRole: 'sn1', preferredRole: 'sn1', ageMs: 1000, epoch: 1 },
        { shardId: 1, ownerRole: 'sn2', preferredRole: 'sn2', ageMs, epoch: 1 },
    ]);
    const nodes = [
        nodeRow('sn1', { shardIds: [0], cpuPercent: 96, ramMB: 950, ramTotalMB: 1000 }),
        nodeRow('sn2', { ageMs: 999999, cpuPercent: null }),
    ];

    // 50s claimable — still inside the grace window: keep it blocked.
    const early = planFleet({ assignments: assignmentsFor(cfg.leaseMs + 50_000), nodes, plan, config: cfg });
    assert.equal(early.targets.get(1), 'sn2', 'not migrated during the grace window');
    assert.ok(early.capacityExhausted.some(e => e.shardId === 1));
    assert.deepEqual(early.degradedTakeovers, []);

    // Past the grace window: the hot, alive node rescues it so it is not dark.
    const late = planFleet({ assignments: assignmentsFor(cfg.leaseMs + cfg.degradedGraceMs + 5_000), nodes, plan, config: cfg });
    assert.equal(late.targets.get(1), 'sn1', 'rescued after the grace window');
    assert.ok(late.degradedTakeovers.some(e => e.shardId === 1 && e.toRole === 'sn1'));
    assert.equal(late.capacityExhausted.length, 0);
});
