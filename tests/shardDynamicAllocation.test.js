/**
 * Dynamic shard allocation — automated fleet tests.
 *
 * A three-cluster fleet is simulated with the REAL allocator modules
 * (MemoryShardStore + ShardCoordinator + ShardRebalancer + planner/health/
 * capacity) and a fake gateway applier. No Discord, no Postgres, no network.
 *
 * Scenarios (from the acceptance criteria):
 *   A normal operation        E recovery
 *   B cluster 1 failure       F multiple failures + capacity exhaustion
 *   C cluster 2 failure       G false failure (delay / reconnect / DB delay)
 *   D cluster 3 failure       H ownership conflict (fencing)
 *                             I rapid recovery (flapping)
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

const { MemoryShardStore, ShardCoordinator } = require('../utils/sharding/coordinator');
const { ShardRebalancer } = require('../utils/sharding/rebalancer');
const { resolveShardConfig } = require('../utils/sharding/config');
const { planShards } = require('../utils/sharding/planner');
const { classifyNode, HealthTracker } = require('../utils/sharding/health');
const { describeFleet } = require('../utils/sharding/status');
const { formatShardLog } = require('../utils/sharding/log');

const SILENT = { log() {}, event() {}, info() {}, warn() {}, error() {} };
const START = 1_000_000;
const ROLES = ['sn1', 'sn2', 'sn3'];

// ── fleet harness ─────────────────────────────────────────────────────────

function createFleet({
    shardCount = 3,
    roles = ROLES,
    env: extraEnv = {},
    rebalancerOptions = {},
    logger = SILENT,
} = {}) {
    const clock = { now: START };
    const store = new MemoryShardStore({ now: () => clock.now });
    const env = {
        SHARD_COUNT: String(shardCount),
        SHARD_NODES: roles.join(','),
        SHARD_MODE: 'auto',
        SHARD_HEARTBEAT_INTERVAL_MS: '30000',
        SHARD_LEASE_MS: '90000',
        ...extraEnv,
    };
    const baseConfig = resolveShardConfig(env, { role: roles[0] });

    const nodes = new Map();
    for (const role of roles) {
        const applier = {
            shardIds: [],
            epochs: {},
            connected: false,
            getState() {
                return {
                    shardIds: [...this.shardIds],
                    ready: this.connected ? this.shardIds.length : 0,
                    total: this.shardIds.length,
                    connected: this.connected,
                };
            },
            async apply(ids) {
                this.shardIds = [...ids].sort((a, b) => a - b);
                this.connected = this.shardIds.length > 0;
                return { ok: true, ready: this.shardIds.length, total: this.shardIds.length };
            },
            getEpochs() { return { ...this.epochs }; },
            setEpoch(id, epoch) { this.epochs[id] = epoch; },
            removeEpoch(id) { delete this.epochs[id]; },
        };
        const coordinator = new ShardCoordinator({
            store, role, nodeName: role, config: { ...baseConfig, role }, logger: SILENT,
        });
        const rebalancer = new ShardRebalancer({
            store,
            coordinator,
            config: { ...baseConfig, role },
            role,
            nodeName: role,
            applier,
            logger,
            now: () => clock.now,
            options: {
                // Fast by default so a scenario does not have to simulate
                // hours; the rolling-cooldown test sets the real defaults.
                rebalanceCooldownMs: 0,
                shardCooldownMs: 0,
                maxPerNode: baseConfig.maxPerNodeExplicit,
                ...rebalancerOptions,
            },
        });
        nodes.set(role, {
            role, applier, coordinator, rebalancer,
            online: true,
            heartbeatAgeMs: 0,
            reportedState: null,
            cpuPercent: 5,
            guildCount: 17,
        });
    }

    function heartbeat(role) {
        const node = nodes.get(role);
        if (!node || !node.online) {
            store.removeNode(role);
            return;
        }
        store.setNode(role, {
            nodeName: role,
            ageMs: node.heartbeatAgeMs,
            pid: 100 + roles.indexOf(role),
            shardIds: node.applier.connected ? node.applier.shardIds : [],
            shardReady: node.applier.connected ? node.applier.shardIds.length : 0,
            shardTotal: node.applier.shardIds.length,
            guildCount: node.guildCount,
            cpuPercent: node.cpuPercent,
            ramMB: 200,
            ramTotalMB: 512,
            heartbeatIntervalMs: 30000,
        });
        if (node.reportedState) {
            store.upsertClusterState({
                role, state: node.reportedState, shardIds: node.applier.shardIds,
                shardReady: node.applier.shardIds.length, shardTotal: node.applier.shardIds.length,
            });
        }
    }

    async function boot() {
        for (const role of roles) {
            heartbeat(role);
            const result = await nodes.get(role).rebalancer.initialClaim();
            const node = nodes.get(role);
            node.applier.shardIds = [...result.shardIds].sort((a, b) => a - b);
            node.applier.connected = node.applier.shardIds.length > 0;
        }
    }

    async function step(rounds = 1, stepMs = 15000) {
        for (let i = 0; i < rounds; i++) {
            clock.now += stepMs;
            for (const role of roles) heartbeat(role);
            for (const role of roles) {
                const node = nodes.get(role);
                if (node.online) await node.rebalancer.tick();
            }
        }
    }

    function assignments() {
        return [...store.assignments.values()]
            .map(a => ({ shardId: a.shardId, role: a.ownerRole, epoch: a.epoch }))
            .sort((a, b) => a.shardId - b.shardId);
    }

    function shardsOf(role) {
        return assignments().filter(a => a.role === role).map(a => a.shardId);
    }

    function duplicateShards() {
        const seen = new Map();
        for (const a of assignments()) seen.set(a.shardId, (seen.get(a.shardId) || 0) + 1);
        return [...seen.entries()].filter(([, n]) => n > 1).map(([id]) => id);
    }

    function servedByOnline() {
        const served = new Set();
        for (const role of roles) {
            const node = nodes.get(role);
            if (node.online) for (const id of node.applier.shardIds) served.add(id);
        }
        return [...served].sort((a, b) => a - b);
    }

    return {
        clock, store, nodes, env, config: baseConfig, roles,
        boot, step, heartbeat, assignments, shardsOf, duplicateShards, servedByOnline,
        kill(role) { nodes.get(role).online = false; },
        revive(role) { nodes.get(role).online = true; nodes.get(role).heartbeatAgeMs = 0; },
        setHeartbeatAge(role, ms) { nodes.get(role).heartbeatAgeMs = ms; },
        setReportedState(role, state) { nodes.get(role).reportedState = state; },
        operations() { return [...store.operations.values()]; },
    };
}

function assertNoDuplicateOwners(fleet, message) {
    assert.deepEqual(fleet.duplicateShards(), [], message || 'no shard may have two owners');
    for (const a of fleet.assignments()) {
        assert.ok(fleet.roles.includes(a.role), `owner ${a.role} must be a configured cluster`);
    }
}

// ── A: normal operation ───────────────────────────────────────────────────

test('A: three clusters distribute every shard exactly once and stay put', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);

    assertNoDuplicateOwners(fleet);
    assert.deepEqual(fleet.servedByOnline(), [0, 1, 2], 'every shard is served');
    for (const role of fleet.roles) {
        assert.equal(fleet.shardsOf(role).length, 1, `${role} owns one shard`);
    }

    // A balanced fleet produces no moves on later ticks (no churn).
    const before = JSON.stringify(fleet.assignments());
    await fleet.step(10);
    assert.equal(JSON.stringify(fleet.assignments()), before, 'a balanced fleet must not be re-planned');
    assertNoDuplicateOwners(fleet);
});

// ── B/C/D: single-cluster failures ────────────────────────────────────────

for (const [label, failed] of [['B: cluster 1', 'sn1'], ['C: cluster 2', 'sn2'], ['D: cluster 3', 'sn3']]) {
    test(`${label} fails — the other two absorb its shards`, async () => {
        const fleet = createFleet({ shardCount: 3 });
        await fleet.boot();
        await fleet.step(6);
        const lostShards = fleet.shardsOf(failed);
        assert.equal(lostShards.length, 1);

        fleet.kill(failed);
        await fleet.step(30);

        assertNoDuplicateOwners(fleet, 'failover must never duplicate ownership');
        const survivors = fleet.roles.filter(r => r !== failed);
        for (const shardId of lostShards) {
            const owner = fleet.assignments().find(a => a.shardId === shardId);
            assert.ok(owner && survivors.includes(owner.role), `shard ${shardId} moved to a survivor`);
        }
        assert.deepEqual(fleet.servedByOnline(), [0, 1, 2], 'all shards are served after failover');
        // Guild routing is by shard, so a shard owned by a survivor means its
        // guilds are reachable; no guild was reassigned independently.
        for (const a of fleet.assignments()) {
            assert.ok(fleet.nodes.get(a.role).online, `${a.role} is online while owning shard ${a.shardId}`);
        }
        const failoverOps = fleet.operations().filter(o => o.event === 'failover_started');
        assert.equal(failoverOps.length, 1, 'exactly one failover operation was logged');
    });
}

// ── E: recovery ───────────────────────────────────────────────────────────

test('E: a recovered cluster rejoins gradually and the fleet rebalances', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);

    fleet.kill('sn1');
    await fleet.step(30);
    assertNoDuplicateOwners(fleet);
    assert.deepEqual(fleet.servedByOnline(), [0, 1, 2]);

    // sn1 comes back. It must stabilise (RECOVERING) before it takes work.
    fleet.revive('sn1');
    await fleet.step(2);
    const recovering = fleet.nodes.get('sn1').rebalancer.health.snapshot().sn1;
    assert.ok(['RECOVERING', 'ONLINE'].includes(recovering.state));

    await fleet.step(25);
    assertNoDuplicateOwners(fleet);
    assert.deepEqual(fleet.servedByOnline(), [0, 1, 2], 'the recovered cluster serves again');
    for (const role of fleet.roles) {
        assert.equal(fleet.shardsOf(role).length, 1, `${role} is back to one shard`);
    }
    assert.ok(fleet.operations().some(o => o.event === 'cluster_recovered' || o.event === 'rebalancing_started'),
        'recovery/rebalance is recorded');
});

// ── F: multiple failures + capacity exhaustion ────────────────────────────

test('F: two failures leave one cluster at capacity and report exhaustion safely', async () => {
    const fleet = createFleet({
        shardCount: 6,
        env: { SHARD_MAX_PER_NODE: '2' },
    });
    await fleet.boot();
    await fleet.step(6);
    assertNoDuplicateOwners(fleet);

    fleet.kill('sn1');
    fleet.kill('sn2');
    await fleet.step(40);

    assertNoDuplicateOwners(fleet, 'capacity exhaustion must not duplicate ownership');
    const survivorShards = fleet.shardsOf('sn3');
    assert.ok(survivorShards.length <= 2, `survivor respects SHARD_MAX_PER_NODE (owns ${survivorShards.length})`);
    assert.ok(fleet.operations().some(o => o.event === 'capacity_limit_reached'),
        'capacity exhaustion is reported');

    // No endless reassignment loop: ownership stops changing.
    const before = JSON.stringify(fleet.assignments());
    await fleet.step(10);
    assert.equal(JSON.stringify(fleet.assignments()), before, 'a capacity-limited fleet must settle');
    const capacityOps = fleet.operations().filter(o => o.event === 'capacity_limit_reached');
    assert.equal(capacityOps.length, 1, 'capacity exhaustion is logged once per episode, not per tick');
});

// ── G: false failure ──────────────────────────────────────────────────────

test('G: a delayed heartbeat does not trigger a mass reassignment', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);
    const before = JSON.stringify(fleet.assignments());

    // 100s late: past the lease's "stale" view but well before the 180s
    // offline threshold.
    fleet.setHeartbeatAge('sn1', 100000);
    await fleet.step(6);
    assert.equal(JSON.stringify(fleet.assignments()), before, 'a late heartbeat must not move shards');
    assert.equal(fleet.operations().filter(o => o.event === 'failover_started').length, 0);
});

test('G: a gateway reconnect (CONNECTING) does not trigger reassignment inside the grace window', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);
    const before = JSON.stringify(fleet.assignments());

    // sn1 reports CONNECTING (reconnecting) for a few ticks but its heartbeat
    // stays fresh. Its shards must stay put.
    fleet.setReportedState('sn1', 'CONNECTING');
    await fleet.step(2);
    assert.equal(JSON.stringify(fleet.assignments()), before, 'a brief reconnect must not move shards');
    assert.equal(fleet.operations().filter(o => o.event === 'failover_started').length, 0);

    fleet.setReportedState('sn1', null);
    await fleet.step(4);
    assert.equal(JSON.stringify(fleet.assignments()), before);
});

test('G: a delayed database response does not reassign anything', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);
    const before = JSON.stringify(fleet.assignments());

    const original = fleet.store.listNodes.bind(fleet.store);
    fleet.store.listNodes = async () => { throw new Error('database response delayed'); };
    await fleet.step(3);
    fleet.store.listNodes = original;

    assert.equal(JSON.stringify(fleet.assignments()), before, 'a DB hiccup must not reassign shards');
    assertNoDuplicateOwners(fleet);
});

// ── H: ownership conflict / fencing ───────────────────────────────────────

test('H: a stale owner is fenced out and cannot keep processing a reassigned shard', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);

    const staleShard = fleet.shardsOf('sn1')[0];
    const staleEpoch = fleet.nodes.get('sn1').applier.getEpochs()[staleShard];
    assert.ok(staleEpoch >= 1);

    fleet.kill('sn1');
    await fleet.step(30);
    const newOwner = fleet.assignments().find(a => a.shardId === staleShard);
    assert.notEqual(newOwner.role, 'sn1', 'the shard was reassigned');
    assert.ok(newOwner.epoch > staleEpoch, 'the ownership generation increased');

    // The old owner tries to renew at its old epoch: it must be told it lost
    // the shard (this is what makes a zombie process drop it).
    const renew = await fleet.store.renewWithEpoch([staleShard], {
        role: 'sn1',
        epochs: { [staleShard]: staleEpoch },
    });
    assert.deepEqual(renew.lost, [staleShard], 'a stale renewal loses the shard');
    assert.deepEqual(renew.renewed, []);

    // And it cannot simply re-claim it: a live owner is never preempted.
    const reclaim = await fleet.store.claimWithEpoch(staleShard, {
        role: 'sn1', nodeName: 'sn1', staleAfterMs: 90000, epoch: staleEpoch + 1,
    });
    assert.equal(reclaim.ok, false, 'the old owner cannot take a shard from a live owner');
    assertNoDuplicateOwners(fleet);
});

test('H: fencing drops a shard from the live gateway when ownership moves', async () => {
    const fleet = createFleet({ shardCount: 3 });
    await fleet.boot();
    await fleet.step(6);
    const shardId = fleet.shardsOf('sn1')[0];

    // Simulate a network partition: sn1 stops heartbeating but keeps serving.
    fleet.nodes.get('sn1').online = false;
    await fleet.step(30);
    assert.ok(!fleet.shardsOf('sn1').includes(shardId), 'ownership moved away');

    // sn1 "comes back" still believing it owns the shard.
    fleet.revive('sn1');
    fleet.nodes.get('sn1').applier.shardIds = [shardId];
    fleet.nodes.get('sn1').applier.connected = true;
    await fleet.step(1);

    assert.ok(!fleet.nodes.get('sn1').applier.shardIds.includes(shardId),
        'the fenced shard was dropped from the stale gateway');
    assertNoDuplicateOwners(fleet);
});

// ── I: rapid recovery ─────────────────────────────────────────────────────

test('I: a flapping cluster does not cause an infinite rebalance loop or duplicate ownership', async () => {
    const fleet = createFleet({
        shardCount: 3,
        // Real rolling cooldowns: one move per window.
        rebalancerOptions: { rebalanceCooldownMs: 60000, shardCooldownMs: 120000 },
    });
    await fleet.boot();
    await fleet.step(6);

    for (let cycle = 0; cycle < 3; cycle++) {
        fleet.kill('sn2');
        await fleet.step(6);
        assertNoDuplicateOwners(fleet);
        fleet.revive('sn2');
        await fleet.step(4);
        assertNoDuplicateOwners(fleet);
    }

    // Let it settle.
    await fleet.step(40);
    assertNoDuplicateOwners(fleet);
    assert.deepEqual(fleet.servedByOnline(), [0, 1, 2]);

    // Bounded operations: 3 failures can never produce a move storm.
    const moves = fleet.operations().filter(o => o.event === 'failover_started' || o.event === 'rebalancing_started');
    assert.ok(moves.length <= 12, `move count stays bounded (${moves.length})`);

    const settled = JSON.stringify(fleet.assignments());
    await fleet.step(10);
    assert.equal(JSON.stringify(fleet.assignments()), settled, 'the fleet converges and stops moving');
});

// ── capacity-aware planning ───────────────────────────────────────────────

test('planning is capacity-aware, not a naive equal split', () => {
    const nodes = [
        { role: 'sn1', eligible: true, cpuPercent: 95, ramMB: 480, ramTotalMB: 512, guildCount: 40 },
        { role: 'sn2', eligible: true, cpuPercent: 5, ramMB: 180, ramTotalMB: 512, guildCount: 10 },
        { role: 'sn3', eligible: true, cpuPercent: 5, ramMB: 180, ramTotalMB: 512, guildCount: 10 },
    ];
    const plan = planShards({ shardCount: 12, nodes, current: {}, options: { maxMovesPerRound: 0 } });
    assert.ok(plan.counts.sn1 < plan.counts.sn2, `hot cluster gets fewer shards (${JSON.stringify(plan.counts)})`);
    assert.equal(plan.counts.sn2, plan.counts.sn3, 'equally loaded clusters get equal shares');
    assert.equal(Object.values(plan.counts).reduce((a, b) => a + b, 0), 12);
});

test('a balanced plan produces zero moves; an unbalanced one produces the minimum', () => {
    const nodes = ROLES.map(role => ({
        role, eligible: true, cpuPercent: 5, ramMB: 200, ramTotalMB: 512, guildCount: 17,
    }));
    const balanced = planShards({
        shardCount: 6,
        nodes,
        current: {
            0: { ownerRole: 'sn1' }, 1: { ownerRole: 'sn2' }, 2: { ownerRole: 'sn3' },
            3: { ownerRole: 'sn1' }, 4: { ownerRole: 'sn2' }, 5: { ownerRole: 'sn3' },
        },
        options: { maxMovesPerRound: 0 },
    });
    assert.deepEqual(balanced.moves, []);
    assert.equal(balanced.balanced, true);

    const lopsided = planShards({
        shardCount: 6,
        nodes,
        current: Object.fromEntries([0, 1, 2, 3, 4, 5].map(id => [id, { ownerRole: 'sn1' }])),
        options: { maxMovesPerRound: 0 },
    });
    assert.equal(lopsided.moves.length, 4, 'four shards must move to balance 6 across 3');
    assert.ok(lopsided.moves.every(m => m.from === 'sn1'));
});

test('one move per round is enforced (rolling reassignment)', () => {
    const nodes = ROLES.map(role => ({
        role, eligible: true, cpuPercent: 5, ramMB: 200, ramTotalMB: 512, guildCount: 17,
    }));
    const plan = planShards({
        shardCount: 6,
        nodes,
        current: Object.fromEntries([0, 1, 2, 3, 4, 5].map(id => [id, { ownerRole: 'sn1' }])),
        options: { maxMovesPerRound: 1 },
    });
    assert.equal(plan.moves.length, 1);
    assert.equal(plan.allMoves.length, 4);
    assert.equal(plan.balanced, false);
});

test('capacity exhaustion is reported instead of overloading a cluster', () => {
    const nodes = [{ role: 'sn1', eligible: true, cpuPercent: 5, ramMB: 200, ramTotalMB: 512, guildCount: 17 }];
    const plan = planShards({ shardCount: 6, nodes, current: {}, options: { maxPerNode: 2, maxMovesPerRound: 0 } });
    assert.equal(plan.capacityExhausted, true);
    assert.equal(plan.unassigned.length, 4);
    assert.equal(plan.target.sn1.length, 2);
});

// ── health: confirmation + false-failure immunity ─────────────────────────

test('a single late heartbeat is DEGRADED but still eligible; two confirm OFFLINE', () => {
    const tracker = new HealthTracker({ confirmations: 2, recoveryStabilizeMs: 60000 });
    const base = {
        heartbeatIntervalMs: 30000, staleAfterMs: 90000,
        shardReady: 1, shardTotal: 1, cpuPercent: 5, ramMB: 100, ramTotalMB: 512,
    };
    const first = tracker.observe('sn1', { ...base, ageMs: 200000, now: START });
    assert.equal(first.state, 'DEGRADED');
    assert.equal(first.offlineConfirmed, false);
    assert.equal(first.eligible, true, 'the first late sample must not make the cluster ineligible');

    const second = tracker.observe('sn1', { ...base, ageMs: 215000, now: START + 15000 });
    assert.equal(second.state, 'OFFLINE');
    assert.equal(second.offlineConfirmed, true);
    assert.equal(second.eligible, false);

    // Back online: RECOVERING first, ONLINE after the stabilisation window.
    const back = tracker.observe('sn1', { ...base, ageMs: 1000, now: START + 30000 });
    assert.equal(back.state, 'RECOVERING');
    assert.equal(back.eligible, false);
    const stable = tracker.observe('sn1', { ...base, ageMs: 1000, now: START + 120000 });
    assert.equal(stable.state, 'ONLINE');
    assert.equal(stable.eligible, true);
});

test('a never-reported cluster is OFFLINE but not a confirmed failure', () => {
    const c = classifyNode({ ageMs: null, now: START }, {});
    assert.equal(c.state, 'OFFLINE');
    assert.equal(c.neverReported, true);
    assert.equal(c.offlineCandidate, false, 'nothing to fail over from — never guess a failure');
});

// ── store: locks, transfers, dedupe ───────────────────────────────────────

test('the allocator lock is exclusive and recovers after its TTL', async () => {
    const clock = { now: START };
    const store = new MemoryShardStore({ now: () => clock.now });
    assert.equal(await store.acquireLock('shard_rebalance', { role: 'sn1', ttlMs: 30000 }), true);
    assert.equal(await store.acquireLock('shard_rebalance', { role: 'sn2', ttlMs: 30000 }), false);
    clock.now += 31000;
    assert.equal(await store.acquireLock('shard_rebalance', { role: 'sn2', ttlMs: 30000 }), true);
    await store.releaseLock('shard_rebalance', { role: 'sn2' });
    assert.equal(await store.acquireLock('shard_rebalance', { role: 'sn3', ttlMs: 30000 }), true);
});

test('operation logging is idempotent', async () => {
    const store = new MemoryShardStore({ now: () => START });
    assert.equal(await store.recordOperation({ operationId: 'op-1', event: 'failover_started' }), true);
    assert.equal(await store.recordOperation({ operationId: 'op-1', event: 'failover_started' }), false);
    assert.equal((await store.listOperations()).length, 1);
});

test('a transfer record moves through its phases and can be cleaned up', async () => {
    const store = new MemoryShardStore({ now: () => START });
    await store.beginTransfer({ shardId: 2, fromRole: 'sn1', toRole: 'sn2', epoch: 4, reason: 'balance' });
    let [transfer] = await store.listTransfers();
    assert.equal(transfer.phase, 'PENDING_SOURCE_RELEASE');
    await store.setTransferPhase(2, 'PENDING_TARGET_READY');
    [transfer] = await store.listTransfers();
    assert.equal(transfer.phase, 'PENDING_TARGET_READY');
    await store.deleteTransfer(2);
    assert.equal((await store.listTransfers()).length, 0);
});

// ── structured logging never leaks secrets ────────────────────────────────

test('structured logs carry the operation context and redact secrets', () => {
    const line = formatShardLog('shard_reassigned', {
        op: 'move:balance:sn1>sn2:2:7', cluster: 'sn2', shard: 2, epoch: 7,
        from: 'sn1', to: 'sn2', token: 'super-secret', password: 'hunter2',
        dbUrl: 'postgres://user:pass@host/db',
    });
    assert.match(line, /^\[SHARD:shard_reassigned\]/);
    assert.match(line, /cluster=sn2/);
    assert.match(line, /shard=2/);
    assert.match(line, /epoch=7/);
    assert.match(line, /from=sn1/);
    assert.doesNotMatch(line, /super-secret|hunter2|postgres:\/\//);
    assert.match(line, /token=<redacted>/);
});

// ── status: six-state vocabulary + shard map ──────────────────────────────

test('describeFleet reports the six-state vocabulary and a per-shard ownership map', () => {
    const nodes = ROLES.map((role, i) => ({
        role, nodeName: role, ageMs: 1000, shardIds: [i], shardReady: 1, shardTotal: 1, guildCount: 10,
    }));
    const assignments = ROLES.map((role, i) => ({ shardId: i, ownerRole: role, epoch: 2, ageMs: 1000 }));
    const clusterStates = [
        { role: 'sn1', state: 'ONLINE', gatewayStatus: 'connected', loadScore: 0.2 },
        { role: 'sn2', state: 'REBALANCING', gatewayStatus: 'connected', loadScore: 0.3 },
        { role: 'sn3', state: 'DEGRADED', gatewayStatus: 'connected', loadScore: 0.4 },
    ];
    const transfers = [{ shardId: 1, fromRole: 'sn1', toRole: 'sn2', epoch: 3, phase: 'PENDING_SOURCE_RELEASE' }];
    const fleet = describeFleet({ nodes, assignments, clusterStates, transfers, shardCount: 3, staleAfterMs: 90000 });

    assert.deepEqual(fleet.clusters.map(c => c.state), ['REBALANCING', 'REBALANCING', 'DEGRADED']);
    assert.deepEqual(fleet.distribution.map(d => d.ownerRole), ['sn1', 'sn2', 'sn3']);
    assert.equal(fleet.failover.active, true);
    assert.equal(fleet.totals.clustersRebalancing, 2);
    assert.equal(fleet.healthy, true);
});

test('describeFleet never reports a dead process as online', () => {
    const nodes = [{ role: 'sn1', nodeName: 'sn1', ageMs: 10 * 60 * 1000, shardIds: [0], shardReady: 1, shardTotal: 1 }];
    const clusterStates = [{ role: 'sn1', state: 'ONLINE' }];
    const fleet = describeFleet({ nodes, assignments: [{ shardId: 0, ownerRole: 'sn1', epoch: 1 }], clusterStates, shardCount: 1, staleAfterMs: 90000 });
    assert.equal(fleet.clusters[0].state, 'OFFLINE');
});

// ── wiring: index.js + dashboard ──────────────────────────────────────────

test('the bot wires the allocator to the gateway and the heartbeat', () => {
    const index = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    assert.match(index, /shardRuntime\.setHooks\(/);
    assert.match(index, /new WebSocketManager\(client\)/);
    assert.match(index, /client\.options\.shards = \[\.\.\.next\]/);
    assert.match(index, /onTick: \(\) => shardRuntime\.tick\(\)/);
    assert.match(index, /guildShardId/, 'guilds are routed by Discord shard math, never assigned');
    assert.match(index, /pruneClientCaches/);
    assert.match(index, /startShardStandby\('rebalanced_away'\)/);
});

test('the Stats page renders cluster cards, a shard map and the new endpoint', () => {
    const pages = fs.readFileSync(path.join(ROOT, 'dashboard/render/pages.js'), 'utf8');
    assert.match(pages, /id="fleet-clusters"/);
    assert.match(pages, /id="fleet-shardmap"/);
    assert.match(pages, /id="fleet-shardmap-legend"/);

    const client = fs.readFileSync(path.join(ROOT, 'dashboard/public/js/fleet.js'), 'utf8');
    assert.match(client, /\/api\/stats\/clusters/);
    assert.match(client, /renderClusters/);
    assert.match(client, /renderShardMap/);
    assert.match(client, /STATE_TONE/);
    assert.match(client, /tone-\$\{tone\}/);

    const server = fs.readFileSync(path.join(ROOT, 'dashboard/server.js'), 'utf8');
    assert.match(server, /app\.get\('\/api\/stats\/clusters'/);
    assert.match(server, /sanitizeClusterStats/);
});

test('the runtime claim + hooks drive the gateway adapter', async () => {
    const { createShardRuntime } = require('../utils/sharding/runtime');
    const store = new MemoryShardStore({ now: () => START });
    const applied = [];
    const client = { options: {}, ws: { destroyed: true, shards: new Map() } };
    const rt = createShardRuntime({
        env: { SHARD_COUNT: '3', SHARD_NODES: 'sn1,sn2,sn3', NODE_ROLE: 'sn1', SHARD_MODE: 'auto' },
        store,
        logger: SILENT,
        client,
    });
    rt.setHooks({
        getClientState: () => {
            const ids = applied.length ? applied[applied.length - 1] : [];
            return { shardIds: ids, ready: ids.length, total: ids.length, connected: ids.length > 0 };
        },
        applyShards: async (ids) => {
            applied.push([...ids]);
            return { ok: true, ready: ids.length, total: ids.length };
        },
    });

    const claim = await rt.claim();
    assert.deepEqual(claim.shardIds, [0], 'the first node bootstraps its deterministic share');
    assert.equal(rt.applyToClient(), true);
    assert.deepEqual(client.options.shards, [0]);
    assert.equal(client.options.shardCount, 3);

    // The fail-open escape hatch serves every shard from one process.
    assert.equal(rt.serveAllShards(client), true);
    assert.deepEqual(client.options.shards, [0, 1, 2]);
});

test('the default mode is dynamic allocation and static is the rollback switch', () => {
    const cfg = resolveShardConfig({ SHARD_COUNT: '3' }, { role: 'sn1' });
    assert.equal(cfg.mode, 'auto');
    const rollback = resolveShardConfig({ SHARD_COUNT: '3', SHARD_MODE: 'static' }, { role: 'sn1' });
    assert.equal(rollback.isStatic, true);
});

test('getNodeStats surfaces the six-state clusters, shard map and in-flight failover', async () => {
    const rows = [
        { role: 'sn1', node_name: 'NR0008', age_ms: 1500, shard_ids: [0], shard_ready: 1, shard_total: 1, guild_count: 17, member_count: 900, uptime_s: 3600, cpu_pct: 8.2, ram_mb: 190, ram_total_mb: 512, pid: 11, version: '3.2.0', last_heartbeat: '2026-01-01T00:00:00Z', heartbeat_interval_ms: 30000 },
        { role: 'sn2', node_name: 'NU3049', age_ms: 10 * 60 * 1000, shard_ids: [1], shard_ready: 1, shard_total: 1, guild_count: 17, member_count: 850, uptime_s: 3500, cpu_pct: 5, ram_mb: 200, ram_total_mb: 512, pid: 12, version: '3.2.0', last_heartbeat: '2026-01-01T00:00:00Z', heartbeat_interval_ms: 30000 },
        { role: 'sn3', node_name: 'NUKN09', age_ms: 2100, shard_ids: [2], shard_ready: 1, shard_total: 1, guild_count: 16, member_count: 800, uptime_s: 3400, cpu_pct: 5.1, ram_mb: 205, ram_total_mb: 512, pid: 13, version: '3.2.0', last_heartbeat: '2026-01-01T00:00:00Z', heartbeat_interval_ms: 30000 },
    ];
    const assignments = [0, 1, 2].map(id => ({ shard_id: id, owner_role: ['sn1', 'sn2', 'sn3'][id], owner_node: 'n', epoch: 2, age_ms: 1500 }));
    const clusterStates = [
        { role: 'sn1', node_name: 'NR0008', cluster_state: 'ONLINE', gateway_status: 'connected', shard_ids: [0], shard_ready: 1, shard_total: 1, guild_count: 17, cpu_pct: 8.2, ram_mb: 190, ram_total_mb: 512, load_score: 0.2, failure_count: 0, ownership_epoch: 2 },
        { role: 'sn2', node_name: 'NU3049', cluster_state: 'ONLINE', gateway_status: 'connected', shard_ids: [1], shard_ready: 1, shard_total: 1, guild_count: 17, cpu_pct: 5, ram_mb: 200, ram_total_mb: 512, load_score: 0.25, failure_count: 1, ownership_epoch: 2 },
        { role: 'sn3', node_name: 'NUKN09', cluster_state: 'REBALANCING', gateway_status: 'connected', shard_ids: [2], shard_ready: 1, shard_total: 1, guild_count: 16, cpu_pct: 5.1, ram_mb: 205, ram_total_mb: 512, load_score: 0.3, failure_count: 0, ownership_epoch: 3 },
    ];
    const transfers = [{ shard_id: 2, from_role: 'sn1', to_role: 'sn3', epoch: 3, phase: 'PENDING_SOURCE_RELEASE', reason: 'balance', age_ms: 3000 }];
    const fakePool = {
        query: async (sql) => {
            if (/FROM bot_node_status/.test(sql)) return { rows };
            if (/FROM bot_shard_assignment/.test(sql)) return { rows: assignments };
            if (/FROM bot_cluster_state/.test(sql)) return { rows: clusterStates };
            if (/FROM bot_shard_transfer/.test(sql)) return { rows: transfers };
            return { rows: [] };
        },
    };
    const seasonPath = require.resolve('../server/seasonDb');
    const previous = require.cache[seasonPath];
    require.cache[seasonPath] = {
        id: seasonPath, filename: seasonPath, loaded: true,
        exports: { seasonPool: fakePool, seasonDb: {}, testSeasonConnection: async () => {} },
    };
    try {
        const dbPath = require.resolve('../dashboard/db');
        delete require.cache[dbPath];
        const db = require('../dashboard/db');
        const stats = await db.getNodeStats();

        assert.equal(stats.nodes.length, 3);
        // A dead process is never reported as online even if its last write
        // said so (sn2's heartbeat is 10 minutes old).
        assert.equal(stats.nodes.find(n => n.role === 'sn2').state, 'OFFLINE');
        // Both ends of a handoff read REBALANCING: the source is releasing and
        // the target is receiving.
        assert.equal(stats.nodes.find(n => n.role === 'sn1').state, 'REBALANCING');
        assert.equal(stats.nodes.find(n => n.role === 'sn3').state, 'REBALANCING');
        assert.deepEqual(stats.distribution.map(d => d.ownerRole), ['sn1', 'sn2', 'sn3']);
        assert.equal(stats.failover.active, true);
        assert.equal(stats.failover.transfers[0].toRole, 'sn3');
        assert.equal(stats.totals.clustersRebalancing, 2);
        assert.equal(stats.mode, 'auto');
    } finally {
        if (previous) require.cache[seasonPath] = previous; else delete require.cache[seasonPath];
        delete require.cache[require.resolve('../dashboard/db')];
    }
});

// ── self-fencing when ownership cannot be proven ──────────────────────────

function renewFailingStore() {
    return {
        listNodes: async () => [{ role: 'sn1', ageMs: 0, shardIds: [0], shardReady: 1, shardTotal: 1 }],
        listAssignments: async () => [{ shardId: 0, ownerRole: 'sn1', epoch: 1, ageMs: 1000 }],
        listTransfers: async () => [],
        listClusterStates: async () => [],
        upsertClusterState: async () => {},
        renewWithEpoch: async () => { throw new Error('connect ECONNREFUSED'); },
        recordOperation: async () => {},
    };
}

function fenceApplier(applied) {
    return {
        getEpochs: () => ({ 0: 1 }),
        getState: () => {
            const ids = applied.length ? applied[applied.length - 1] : [0];
            return { shardIds: ids, ready: ids.length, total: ids.length, connected: ids.length > 0 };
        },
        apply: async (ids) => { applied.push([...ids]); return { ok: true, ready: ids.length, total: ids.length }; },
        setEpoch: () => {},
        removeEpoch: () => {},
    };
}

function fenceRebalancer({ store, applied, now, options }) {
    return new ShardRebalancer({
        store,
        coordinator: {
            acquireLock: async () => true,
            releaseLock: async () => true,
            beginTransfer: async () => {},
            setTransferPhase: async () => {},
            deleteTransfer: async () => {},
            recordOperation: async () => {},
            claimWithEpoch: async () => ({ ok: false }),
            releaseShards: async () => [],
        },
        config: resolveShardConfig(
            { SHARD_COUNT: '3', SHARD_NODES: 'sn1,sn2,sn3', NODE_ROLE: 'sn1', SHARD_MODE: 'auto' },
            { role: 'sn1' },
        ),
        role: 'sn1',
        applier: fenceApplier(applied),
        logger: SILENT,
        now: () => now.value,
        options,
    });
}

test('a sustained inability to renew leases self-fences the node (no split brain)', async () => {
    const applied = [];
    const now = { value: START };
    const rb = fenceRebalancer({ store: renewFailingStore(), applied, now, options: { renewFenceGraceMs: 60000 } });

    await rb.tick();                 // first failure: start the clock
    assert.equal(applied.length, 0, 'one failed renew must not drop the shard');

    now.value = START + 30000;
    await rb.tick();                 // 30s: still inside the grace
    assert.equal(applied.length, 0, 'a transient blip must be tolerated');

    now.value = START + 60000;
    await rb.tick();                 // 60s: ownership can no longer be proven
    assert.deepEqual(applied[0], [], 'the node must stop serving before the lease lapses');
});

test('self-fencing can be disabled explicitly', async () => {
    const applied = [];
    const now = { value: START };
    const rb = fenceRebalancer({ store: renewFailingStore(), applied, now, options: { renewFenceGraceMs: 0 } });

    for (let i = 0; i < 5; i++) {
        await rb.tick();
        now.value += 60000;
    }
    assert.equal(applied.length, 0, 'renewFenceGraceMs=0 keeps the legacy behaviour');
});

// ── batched failover (a dead node's shards move as one reshard) ───────────

test("a dead cluster's shards are reclaimed in one batch, not one per cooldown", async () => {
    const now = { value: START };
    const store = new MemoryShardStore({ now: () => now.value });
    const config = resolveShardConfig(
        { SHARD_COUNT: '4', SHARD_NODES: 'sn1,sn2', NODE_ROLE: 'sn1', SHARD_MODE: 'auto' },
        { role: 'sn1' },
    );
    const claimOpts = { nodeName: 'n', staleAfterMs: config.staleAfterMs, epoch: 1 };
    await store.claimWithEpoch(0, { ...claimOpts, role: 'sn1' });
    await store.claimWithEpoch(1, { ...claimOpts, role: 'sn1' });
    await store.claimWithEpoch(2, { ...claimOpts, role: 'sn2' });
    await store.claimWithEpoch(3, { ...claimOpts, role: 'sn2' });
    now.value = START + 200000; // sn2's leases have lapsed

    const coordinator = new ShardCoordinator({ store, role: 'sn1', nodeName: 'NR0008', config });
    const applied = [];
    const applier = {
        getEpochs: () => ({ 0: 1, 1: 1 }),
        getState: () => ({ shardIds: [0, 1], ready: 2, total: 2, connected: true }),
        apply: async (ids) => { applied.push([...ids]); return { ok: true, ready: ids.length, total: ids.length }; },
        setEpoch: () => {},
        removeEpoch: () => {},
    };
    const rb = new ShardRebalancer({ store, coordinator, config, role: 'sn1', applier, logger: SILENT, now: () => now.value });

    const plan = planShards({
        shardCount: 4,
        nodes: [{ role: 'sn1', eligible: true, shardReady: 2, shardTotal: 2 }, { role: 'sn2', eligible: false }],
        current: await store.listAssignments(),
        options: { maxMovesPerRound: 1 },
    });
    assert.equal(plan.allMoves.filter(m => m.kind === 'failover').length, 2, 'two shards are orphaned');

    const moves = await rb._reclaimFailover(plan, [], { sn2: { eligible: false } }, now.value);

    assert.equal(moves.length, 2, 'both shards are reclaimed in this tick');
    assert.equal(applied.length, 1, 'one gateway reshard for the whole batch');
    assert.deepEqual(applied[0], [0, 1, 2, 3], 'the survivor now serves all four shards');
    const rows = await store.listAssignments();
    assert.deepEqual(rows.map(r => r.ownerRole), ['sn1', 'sn1', 'sn1', 'sn1']);
});

test('SHARD_FAST_FAILOVER shortens detection and an explicit value still wins', () => {
    const normal = resolveShardConfig({ SHARD_COUNT: '3' }, { role: 'sn1' });
    const fast = resolveShardConfig({ SHARD_COUNT: '3', SHARD_FAST_FAILOVER: 'true' }, { role: 'sn1' });
    assert.equal(normal.fastFailover, false);
    assert.equal(fast.fastFailover, true);
    assert.equal(fast.heartbeatMs, 15000);
    assert.equal(fast.leaseMs, 45000);

    const explicit = resolveShardConfig(
        { SHARD_COUNT: '3', SHARD_FAST_FAILOVER: 'true', SHARD_HEARTBEAT_INTERVAL_MS: '20000' },
        { role: 'sn1' },
    );
    assert.equal(explicit.heartbeatMs, 20000, 'an explicit env value overrides the profile');
});

test('the self-fence grace is derived below the lease in both profiles', () => {
    const make = (env) => {
        const config = resolveShardConfig(env, { role: 'sn1' });
        return new ShardRebalancer({
            store: new MemoryShardStore({ now: () => START }),
            coordinator: {},
            config,
            role: 'sn1',
            logger: SILENT,
            now: () => START,
        });
    };
    const normal = make({ SHARD_COUNT: '3' });
    const fast = make({ SHARD_COUNT: '3', SHARD_FAST_FAILOVER: 'true' });
    assert.equal(normal.options.renewFenceGraceMs, 60000);
    assert.ok(normal.options.renewFenceGraceMs < normal.config.leaseMs);
    assert.equal(fast.options.renewFenceGraceMs, 30000);
    assert.ok(fast.options.renewFenceGraceMs < fast.config.leaseMs);
});

// ── static mode / no assignment rows: the heartbeat is the truth ──────────

test('the fleet size and shard map work with no assignment rows (static mode)', () => {
    const fleet = describeFleet({
        nodes: [
            { role: 'sn1', ageMs: 1000, shardIds: [0, 1, 2, 3], shardReady: 4, shardTotal: 4 },
            { role: 'sn2', ageMs: 1000, shardIds: [4, 5, 6, 7], shardReady: 4, shardTotal: 4 },
            { role: 'sn3', ageMs: 1000, shardIds: [8, 9, 10, 11], shardReady: 4, shardTotal: 4 },
        ],
        assignments: [],
        clusterStates: [],
        transfers: [],
        shardCount: 0,
        staleAfterMs: 90000,
    });
    assert.equal(fleet.totals.shards, 12, 'the fleet size comes from the reported shard ids');
    assert.equal(fleet.distribution.length, 12);
    assert.equal(fleet.distribution[0].ownerRole, 'sn1');
    assert.equal(fleet.distribution[7].ownerRole, 'sn2');
    assert.equal(fleet.distribution[11].ownerRole, 'sn3');
    assert.equal(fleet.totals.shardsAssigned, 12);
    assert.equal(fleet.distribution.some(d => d.unassigned), false);
    assert.equal(fleet.duplicates.length, 0);
});

test('a stale assignment row the live owner contradicts is ignored', () => {
    const fleet = describeFleet({
        nodes: [
            { role: 'sn1', ageMs: 1000, shardIds: [0, 1], shardReady: 2, shardTotal: 2 },
            { role: 'sn2', ageMs: 1000, shardIds: [6, 7], shardReady: 2, shardTotal: 2 },
            { role: 'sn3', ageMs: 1000, shardIds: [2, 3], shardReady: 2, shardTotal: 2 },
        ],
        // Left over from a previous auto run; sn2 no longer reports shard 2.
        assignments: [{ shardId: 2, ownerRole: 'sn2', ageMs: 500000, epoch: 3 }],
        clusterStates: [],
        transfers: [],
        shardCount: 8,
        staleAfterMs: 90000,
    });
    const shard2 = fleet.distribution.find(d => d.shardId === 2);
    assert.equal(shard2.ownerRole, 'sn3', 'the live heartbeat wins over the leftover row');
    assert.equal(shard2.duplicate, false);
    assert.equal(fleet.duplicates.length, 0);
});
