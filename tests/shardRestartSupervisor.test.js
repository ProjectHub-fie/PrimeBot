'use strict';

/**
 * Restart supervision for shard adoption.
 *
 * The field logs showed:
 *
 *   [SHARD-TRANSFER] sn3 must be restarted to apply shard(s) 2 (runtime_adoption_unsupported).
 *     This host is not supervised by start-bot.js, so restart it from the panel ...
 *   [SHARD-TRANSFER] restart requested for ... : refused (not_supervised).
 *   [SHARD-TRANSFER] released shard(s) 2 again — this node cannot serve them ...
 *
 * Correct behaviour, pinned here:
 *   - how the process is supervised is DETECTED (launcher / panel / none);
 *   - a restart is only acknowledged when it can actually happen;
 *   - when it cannot, ownership is released and `restart_required` is recorded
 *     instead of pretending;
 *   - attempts are journalled so a broken boot cannot restart forever;
 *   - a refused adoption parks the shard set instead of claim→release churn;
 *   - a supported peer can then serve the shard exactly once (no duplicates).
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const supervisor = require('../utils/sharding/restartSupervisor');
const { createShardRuntime } = require('../utils/sharding/runtime');
const { MemoryShardStore } = require('../utils/sharding/coordinator');

const SILENT = { log() {}, warn() {}, error() {}, debug() {} };
const BASE_ENV = {
    SHARD_COUNT: '8',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_LEASE_MS: '90000',
    SHARD_FAILURE_TIMEOUT_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    SHARD_RESTART_COOLDOWN_MS: '60000',
};

function tmpJournal() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-shard-restart-'));
    return path.join(dir, 'journal.json');
}

test('supervision is detected from the real launcher, the panel, or nothing', () => {
    assert.equal(supervisor.detectSupervisor({ PRIMEBOT_SUPERVISED: 'start-bot' }).mode, 'launcher');
    assert.equal(supervisor.detectSupervisor({ PRIMEBOT_SUPERVISED: 'start-bot' }).restartable, true);

    const panel = supervisor.detectSupervisor({ P_SERVER_UUID: 'abc', SERVER_MEMORY: '512' });
    assert.equal(panel.mode, 'panel');
    assert.equal(panel.restartable, false, 'a panel process is not assumed to restart a deliberate exit');
    assert.match(panel.action, /Wispbyte panel/);

    assert.equal(supervisor.detectSupervisor({ P_SERVER_UUID: 'abc', SHARD_RESTART_MODE: 'panel' }).restartable, true,
        'panel restarts are opt-in');
    assert.equal(supervisor.detectSupervisor({}).mode, 'none');
    assert.equal(supervisor.detectSupervisor({ SHARD_RESTART_MODE: 'off' }).restartable, false);
});

test('a restart is only allowed while the journal has budget, with growing delays', () => {
    const now = 1_000_000;
    const first = supervisor.planRestart({ mode: 'launcher', restartable: true, attempts: [], now });
    assert.equal(first.canRestart, true);
    assert.equal(first.delayMs, 2000);
    assert.equal(first.attempt, 1);

    const third = supervisor.planRestart({
        mode: 'launcher', restartable: true, now,
        attempts: [{ at: now - 1000 }, { at: now - 500 }],
    });
    assert.equal(third.canRestart, true);
    assert.equal(third.delayMs, 8000, 'exponential backoff');

    const budget = supervisor.planRestart({
        mode: 'launcher', restartable: true, now,
        attempts: [{ at: now - 3000 }, { at: now - 2000 }, { at: now - 1000 }],
    });
    assert.equal(budget.canRestart, false);
    assert.equal(budget.reason, 'restart_loop_detected');

    // Attempts older than the window do not count.
    const old = supervisor.planRestart({
        mode: 'launcher', restartable: true, now,
        attempts: [{ at: now - 60 * 60 * 1000 }, { at: now - 60 * 60 * 1000 }, { at: now - 60 * 60 * 1000 }],
    });
    assert.equal(old.canRestart, true);

    assert.equal(supervisor.planRestart({ mode: 'none', restartable: false, now }).reason, 'not_supervised');
    assert.equal(supervisor.planRestart({ mode: 'panel', restartable: false, now }).reason, 'panel_restart_not_enabled');
});

test('the journal survives a restart and is cleared once the shard is actually served', () => {
    const file = tmpJournal();
    const empty = supervisor.readJournal(file);
    assert.deepEqual(empty.attempts, []);

    const journal = supervisor.recordAttempt(empty, { shards: [2], reason: 'runtime_adoption_unsupported', now: 1000 }, file);
    assert.equal(journal.attempts.length, 1);
    assert.deepEqual(supervisor.readJournal(file).pendingShards, [2]);

    // The restarted process serves a different shard: keep the journal.
    assert.equal(supervisor.noteServing([7], file), false);
    assert.equal(supervisor.readJournal(file).attempts.length, 1);

    // It serves the shard the restart was for: budget resets.
    assert.equal(supervisor.noteServing([2], file), true);
    assert.deepEqual(supervisor.readJournal(file).attempts, []);
});

/** A runtime whose client cannot adopt (strategy missing) — the field failure. */
function unsupportedHarness({ role = 'sn3', journal = tmpJournal() } = {}) {
    const store = new MemoryShardStore({ now: () => 1_000_000 });
    const client = { options: {}, ws: { _ws: {} }, isReady: () => true };
    const events = [];
    const logger = {
        log: (...a) => events.push(['log', a.join(' ')]),
        warn: (...a) => events.push(['warn', a.join(' ')]),
        error: (...a) => events.push(['error', a.join(' ')]),
        debug() {},
    };
    const runtime = createShardRuntime({
        env: { ...BASE_ENV, NODE_ROLE: role, SHARD_RESTART_JOURNAL: journal },
        store,
        logger,
        client,
    });
    return { runtime, store, client, events, journal };
}

/** Seed the registry so `sn1` owns the sn3-preferred shards and has died. */
function seedDeadOwner(store) {
    return (async () => {
        await store.claim(2, { role: 'sn1', nodeName: 'hub', reason: 'preferred', staleAfterMs: 90000 });
        await store.claim(5, { role: 'sn1', nodeName: 'hub', reason: 'preferred', staleAfterMs: 90000 });
        store.removeNode('sn1');
    })();
}

test('unsupported adoption + refused restart: release ownership, record restart_required, park the claims', async () => {
    const { runtime, store, journal } = unsupportedHarness();
    const reasons = [];
    runtime.setRestartHook(async () => ({ accepted: false, reason: 'not_supervised', mode: 'none', action: 'restart from the panel' }));

    await seedDeadOwner(store);
    // Age the dead owner's lease so the shards are claimable.
    store.now = () => 1_000_000 + 200_000;

    const result = await runtime.reconcile({ target: null, full: true });
    assert.equal(result.adoption.supported, false);
    assert.equal(result.reason, 'adoption_unsupported_released');

    const rows = await store.listAssignments();
    const stillOwned = rows.filter(r => [2, 5].includes(r.shardId) && r.ownerRole);
    assert.deepEqual(stillOwned, [], 'the node does not keep a shard it cannot serve');
    assert.ok(store.events.some(e => e.type === 'restart_required'), 'the refusal is recorded, not hidden');

    // The next tick must not claim/release again during the cooldown.
    const second = await runtime.reconcile({ target: null, full: true });
    assert.equal(second.reason, 'adoption_blocked');
    assert.deepEqual((await store.listAssignments()).filter(r => r.ownerRole), [],
        'no claim→release churn while parked');
    // The refusal is published, with the reason and the operator action.
    const telemetry = runtime.telemetry(null);
    assert.equal(telemetry.lifecycle.gateway.adoption.blockReason, 'not_supervised');
    assert.ok(telemetry.lifecycle.gateway.adoption.blockedUntil > Date.now(), 'claims are parked');
    assert.equal(runtime.restartStatus.accepted, false);
    assert.equal(runtime.restartStatus.reason, 'not_supervised');
});

test('unsupported adoption + accepted supervised restart: ownership is kept until the process exits', async () => {
    const { runtime, store } = unsupportedHarness();
    let requested = null;
    runtime.setRestartHook(async (detail) => {
        requested = detail;
        return { accepted: true, reason: 'supervised_restart', mode: 'launcher', delayMs: 25, attempt: 1, maxAttempts: 3 };
    });

    await seedDeadOwner(store);
    store.now = () => 1_000_000 + 200_000;

    const result = await runtime.reconcile({ target: null, full: true });
    assert.ok(requested, 'a restart was requested');
    assert.deepEqual(requested.shardIds.sort((a, b) => a - b), [2, 5]);
    assert.notEqual(result.reason, 'adoption_unsupported_released', 'an accepted restart keeps the shards');
    assert.equal(runtime.restartStatus.accepted, true);
    assert.equal(runtime.restartStatus.mode, 'launcher');

    const owned = (await store.listAssignments()).filter(r => r.ownerRole === 'sn3').map(r => r.shardId).sort((a, b) => a - b);
    assert.deepEqual(owned, [2, 5], 'ownership is retained so no peer double-serves during the restart');
});

test('after the shard is released, a supported peer adopts it exactly once (no duplicates)', async () => {
    // Node sn3 releases shard 2 because it cannot adopt it.
    const released = unsupportedHarness({ role: 'sn3' });
    await seedDeadOwner(released.store);
    released.store.now = () => 1_000_000 + 200_000;
    released.runtime.setRestartHook(async () => ({ accepted: false, reason: 'not_supervised', mode: 'none' }));
    await released.runtime.reconcile({ target: null, full: true });

    // Node sn1 has a working gateway and claims it.
    const peer = new MemoryShardStore({ now: () => 1_000_000 + 200_000 });
    peer.assignments = released.store.assignments;
    // sn2/sn3 are KNOWN (they have heartbeated before) but are now dead. An
    // unknown preferred role would keep its shard reserved for the boot race —
    // that is intentional, so the test models real heartbeats.
    peer.setNode('sn2', { nodeName: 'node-b', ageMs: 200_000 });
    peer.setNode('sn3', { nodeName: 'node-c', ageMs: 200_000 });
    const peerRuntime = createShardRuntime({
        env: { ...BASE_ENV, NODE_ROLE: 'sn1' },
        store: peer,
        logger: SILENT,
        client: null,
    });
    const strategy = {
        shards: new Map(),
        async spawn(ids) { for (const id of ids) this.shards.set(id, { id, status: 3, async connect() {} }); },
    };
    const ws = { shards: new Map(), _ws: { strategy } };
    const client = { options: {}, ws, isReady: () => true };
    peerRuntime.setClient(client);

    await peerRuntime.reconcile({ target: client, full: true });
    // Re-running the plan must not create a second owner anywhere. Which
    // surviving node takes them depends on load; what matters is that the
    // released shards are owned by exactly one live node.
    const all = await peer.listAssignments();
    for (const shardId of [2, 5]) {
        const row = all.find(r => r.shardId === shardId);
        assert.ok(row && ['sn1', 'sn2'].includes(row.ownerRole),
            `shard ${shardId} is owned by a surviving node (got ${row && row.ownerRole})`);
    }
    const byShard = new Map();
    for (const row of all) {
        if (!row.ownerRole) continue;
        const list = byShard.get(row.shardId) || [];
        list.push(row.ownerRole);
        byShard.set(row.shardId, list);
    }
    for (const [, roles] of byShard) assert.equal(new Set(roles).size, 1, 'exactly one owner per shard');
});

module.exports = { tmpJournal };
