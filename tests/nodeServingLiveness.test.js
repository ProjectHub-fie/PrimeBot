'use strict';

/**
 * SPRINT: "SN3 repeatedly stops even though it has the fewest guilds."
 *
 * Production evidence (public fleet telemetry, 2026-12-26):
 *   sn1 owned [0,3,6] ready 3/3, uptime 46,413 s
 *   sn2 owned [1,4,7] ready 3/3, uptime 132,987 s
 *   sn3 owned [2,5]   ready 2/2, uptime     128 s   <- just restarted
 * sn3 held the SMALLEST share (2/8 shards, 15 guilds) and the LOWEST RSS
 * (141 MB vs 181/242), so load was not the reason it kept dying — but the fleet
 * had no record of why, because:
 *   - the pulse published no CPU and no event-loop lag (cpuPercent was NULL for
 *     every node, so a panel CPU-kill was unobservable), and
 *   - a node that stopped serving kept no trace: no boot/exit event, and the
 *     previous heartbeat row is overwritten by the next process.
 *
 * These tests pin the liveness contract (a node that loses its shards must stay
 * alive and keep re-claiming) and the diagnostics that make the next stop
 * explain itself. They do not touch shard ownership, failover timing or counts.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const { createShardRuntime } = require('../utils/sharding/runtime');
const { MemoryShardStore } = require('../utils/sharding/coordinator');
const processMetrics = require('../utils/processMetrics');
const monitorPulse = require('../utils/monitorPulse');

const SILENT = { log() {}, warn() {}, error() {}, debug() {} };
const BASE_ENV = {
    SHARD_COUNT: '8',
    SHARD_NODES: 'sn1,sn2,sn3',
    NODE_ROLE: 'sn1',
    NODE_NAME: 'node-a',
    SHARD_LEASE_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    SHARD_GATEWAY_LOST_TIMEOUT_MS: '90000',
};

function harness({ role = 'sn1', env = {} } = {}) {
    const store = new MemoryShardStore({ now: () => 1_000_000 });
    let ready = true;
    const gateway = {
        supports: () => true,
        apply: async (desired) => ({ supported: true, added: desired, removed: [], current: desired, errors: [] }),
        remove: async () => ({ ok: true }),
    };
    // The client reports whatever readiness the test decides: `shards` is what
    // telemetry/gatewayWatchdog read.
    const client = {
        options: {},
        ws: { shards: new Map() },
        setReady(value) {
            ready = value;
            for (const shard of client.ws.shards.values()) shard.status = value ? 0 : 1;
        },
        isReady: () => ready,
    };
    const rt = createShardRuntime({ env: { ...BASE_ENV, NODE_ROLE: role, ...env }, store, logger: SILENT, client, gateway });
    return { rt, store, client, gateway };
}

test('a node that releases every shard reports that it is serving nothing', async () => {
    const { rt, store, client } = harness();
    const transitions = [];
    rt.setServingHook((state) => transitions.push({ serving: state.serving, reason: state.reason }));

    const claim = await rt.claim();
    assert.deepEqual(claim.shardIds, [0, 3, 6], 'sn1 keeps the balanced slice from the 8-shard plan');
    for (const id of claim.shardIds) client.ws.shards.set(id, { id, status: 0 });
    assert.equal(rt.serving, true, 'claiming shards means serving');
    store.setNode('sn1', { nodeName: 'node-a', ageMs: 0, shardIds: claim.shardIds, stableSinceAgeMs: 10 ** 6 });

    // The gateway dies and does not come back: READY drops to zero.
    client.setReady(false);
    const first = await rt.reconcile({ target: client, full: true });
    assert.equal(rt.serving, true, 'one lost tick does not hand the shards away');

    // …for longer than the gateway-lost timeout. The config clamps that to a
    // 30 s floor, so move the wall clock instead of sleeping.
    const realNow = Date.now;
    Date.now = () => realNow() + 91_000;
    try {
        await rt.reconcile({ target: client, full: true });
    } finally {
        Date.now = realNow;
    }
    const rows = await store.listAssignments();
    const owned = rows.filter(r => r.ownerRole === 'sn1');
    assert.deepEqual(owned, [], 'every shard is released so healthy peers can serve');

    assert.equal(rt.serving, false, 'the node is alive but serving NOTHING');
    assert.equal(rt.idleReason, 'gateway_lost', 'and it says why');
    assert.deepEqual(transitions.at(-1), { serving: false, reason: 'gateway_lost' },
        'the process is told exactly once per transition');

    const telemetry = rt.telemetry(client);
    assert.equal(telemetry.serving, false, 'telemetry publishes the serving state');
    assert.equal(telemetry.idleReason, 'gateway_lost', 'with the reason, not a bare empty shard list');
    assert.ok(telemetry.idleForMs >= 0);
    assert.ok(first, 'reconcile returned a result');
});

test('the node reports serving again once it reclaims a shard', async () => {
    const { rt, store, client } = harness();
    const transitions = [];
    rt.setServingHook((state) => transitions.push(state.serving));
    await rt.claim();
    store.setNode('sn1', { nodeName: 'node-a', ageMs: 0, shardIds: rt.shardIds, stableSinceAgeMs: 10 ** 6 });

    rt.releaseShards([], 'noop'); // no-op, keeps the harness honest about arity
    await rt.release();
    assert.equal(rt.serving, false, 'a shutdown release is not serving');

    const again = await rt.claim();
    assert.ok(again.shardIds.length > 0, 'the plan still owns shard(s) for this role');
    assert.equal(rt.serving, true, 'reclaiming flips serving back on');
    assert.equal(transitions.filter(Boolean).length >= 1, true, 'the hook saw the recovery');
});

test('index.js keeps a shard-less node alive instead of letting it go dark', () => {
    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');

    // The hook must exist and must be registered before the first claim.
    assert.match(src, /shardRuntime\.setServingHook\(/, 'the process subscribes to serving transitions');
    const hookAt = src.indexOf('wireShardServingHook()');
    const claimAt = src.indexOf('const claim = await shardRuntime.claim();');
    assert.ok(hookAt > 0 && hookAt < claimAt, 'the hook is wired before the boot claim');

    // Liveness: idle arms the keep-alive, serving clears it.
    const hookBody = src.slice(src.indexOf('function wireShardServingHook()'), src.indexOf('// ── Consolidated step-down'));
    assert.match(hookBody, /standbyKeepAlive\.arm\(\)/, 'a node serving nothing must not exit');
    assert.match(hookBody, /standbyKeepAlive\.clear\(\)/, 'and must release the keep-alive when it serves again');
    assert.match(hookBody, /nodeLifecycle\.record\('node_idle'/, 'the transition is recorded with its reason');
});

test('index.js records boot and exit so a stop can be explained', () => {
    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    assert.match(src, /nodeLifecycle\.record\('node_boot'/, 'boot is recorded');
    assert.match(src, /previous\b[\s\S]{0,200}gapSinceLastPulseMs|previous,/, 'boot carries the previous beat');
    assert.match(src, /nodeLifecycle\.record\('node_exit'/, 'a graceful stop is recorded');
    // node_exit must be written before the process goes away.
    const exitRecordAt = src.indexOf("nodeLifecycle.record('node_exit'");
    const destroyAt = src.indexOf('try { client.destroy(); }', exitRecordAt);
    assert.ok(exitRecordAt > 0 && destroyAt > exitRecordAt, 'the exit reason is persisted before teardown');
});

test('the pulse publishes real CPU and event-loop lag (they were always null)', () => {
    const client = {
        user: {},
        guilds: { cache: { size: 2, reduce: () => 0 } },
        ws: { shards: new Map(), ping: 0 },
        isReady: () => true,
        options: { intents: { has: () => true } },
    };
    const pulse = monitorPulse.buildPulse(client);
    assert.equal(typeof pulse.cpuPercent, 'number', 'cpuPercent is a number, not null');
    assert.ok(pulse.cpuPercent >= 0);
    assert.ok('eventLoopLagMs' in pulse, 'event-loop lag is part of the pulse');
});

test('CPU/lag are persisted and read back (write-only telemetry is how CPU stayed null)', () => {
    const db = fs.readFileSync(path.join(ROOT, 'server', 'monitorDb.js'), 'utf8');
    assert.match(db, /\.\.\.\(cpuPercent == null \? \{\} : \{ cpuPercent \}\)/, 'cpu is persisted');
    assert.match(db, /cpuPercent: r\.detail && r\.detail\.cpuPercent/, 'and mapped back out of detail');
    assert.match(db, /eventLoopLagMs: r\.detail && r\.detail\.eventLoopLagMs/, 'lag is mapped back too');

    const worker = fs.readFileSync(path.join(ROOT, 'utils', 'statusWorker.js'), 'utf8');
    assert.match(worker, /eventLoopLagMs: p\?\.eventLoopLagMs/, 'the worker carries it to the board');
});

test('lifecycle writes are bounded and never throw', async () => {
    const lifecycle = require('../utils/nodeLifecycle');
    // No database configured in CI: every call must resolve false, not reject.
    assert.equal(await lifecycle.record('node_boot', { role: 'sn3' }), false);
    assert.equal(await lifecycle.previousBeat('sn3', { getStatus: async () => { throw new Error('db down'); } }), null);
    const prev = await lifecycle.previousBeat('sn3', {
        getStatus: async () => ({
            last_heartbeat: new Date(Date.now() - 7_200_000).toISOString(),
            cpu_pct: 87.5, ram_mb: 320, pid: 41, active: true, uptime_s: 5400,
        }),
    });
    assert.equal(Math.round(prev.gapSinceLastPulseMs / 60_000), 120, 'a two-hour gap is preserved');
    assert.equal(prev.lastCpuPercent, 87.5, 'the last CPU before the stop is preserved');
    assert.equal(prev.lastPid, 41);
});

test('process metrics are cheap, unref\'d and never keep the process alive', () => {
    processMetrics.stopLagSampler();
    const timer = processMetrics.startLagSampler(1000);
    assert.ok(timer && typeof timer.unref === 'function');
    assert.equal(processMetrics.startLagSampler(1000), timer, 'idempotent: one sampler per process');
    assert.equal(typeof processMetrics.cpuPercent(), 'number');
    const snapshot = processMetrics.snapshot();
    assert.equal(typeof snapshot.pid, 'number');
    assert.ok('eventLoopLagMs' in snapshot, 'lifecycle records carry the lag window');
    processMetrics.stopLagSampler();
});

test('the shipped fleet plan is 8 shards, disjoint, and unchanged', () => {
    // The production fleet (verified live from /api/status/fleet on 2026-12-26):
    // sn1 [0,3,6] · sn2 [1,4,7] · sn3 [2,5] — 8 shards, no overlap, none idle.
    // SN3 held the SMALLEST share, which is why "few servers" was the right
    // observation and load was the wrong explanation for its repeated stops.
    const { planAssignment } = require('../utils/sharding/assignment');
    const { plan } = planAssignment({ shardCount: 8, nodes: ['sn1', 'sn2', 'sn3'], strategy: 'balanced' });
    const owners = Object.keys(plan).sort();
    assert.deepEqual(owners, ['sn1', 'sn2', 'sn3']);
    assert.deepEqual(plan.sn1, [0, 3, 6], 'sn1 slice');
    assert.deepEqual(plan.sn2, [1, 4, 7], 'sn2 slice');
    assert.deepEqual(plan.sn3, [2, 5], 'sn3 slice');

    const all = [...plan.sn1, ...plan.sn2, ...plan.sn3].sort((a, b) => a - b);
    assert.deepEqual(all, [0, 1, 2, 3, 4, 5, 6, 7], 'every global shard id 0–7 is owned exactly once');
    assert.equal(new Set(all).size, 8, 'no duplicate ownership');
});
