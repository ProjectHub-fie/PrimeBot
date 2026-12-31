'use strict';

/**
 * Post-transfer shard readiness + guild availability.
 *
 * Production report this pins (8 shards, three clusters, 70 guilds):
 *
 *   Cluster 1  Online    36 guilds   31 online    5 offline   Degraded
 *   Cluster 2  Online    34 guilds   24 online   10 offline   Degraded
 *   Cluster 3  Offline    0 guilds    0 online    0 offline   Offline
 *
 * Failover had happened: the dead node's shard rows were claimed by sn1/sn2.
 * What the fleet could not do was prove the transferred shards were actually
 * serving, so 15 guilds stayed offline on healthy nodes with no reason, no
 * retry state and no way to tell "transfer in progress" from "shard dead".
 *
 * These scenarios pin the contract:
 *
 *   A. a transfer is COMPLETE only when Discord confirmed READY/RESUMED for the
 *      shard on the destination node (a database row is never enough);
 *   B. an attached-but-not-READY shard stays a pending transfer, is re-verified
 *      every tick, is re-adopted after SHARD_READY_TIMEOUT_MS and is released to
 *      a peer only after the bounded retries — never reported as recovered;
 *   C. guild availability comes from the owner's runtime facts (per-shard READY,
 *      the owner's own unavailable guilds, its per-shard guild cache), never from
 *      "the node is healthy" or "the database row exists";
 *   D. every one of the 70 guilds is accounted for, with its owner, shard and
 *      reason, before and after recovery.
 */

const test = require('node:test');
const assert = require('node:assert');

const { MemoryShardStore } = require('../utils/sharding/coordinator');
const { createShardRuntime } = require('../utils/sharding/runtime');
const { ShardGatewayController } = require('../utils/sharding/gateway');
const guildStatus = require('../utils/sharding/guildStatus');

const ENV = {
    SHARD_COUNT: '8',
    SHARD_NODES: 'sn1,sn2,sn3',
    SHARD_LEASE_MS: '90000',
    SHARD_HEARTBEAT_INTERVAL_MS: '30000',
    SHARD_FAILURE_TIMEOUT_MS: '90000',
    SHARD_RECOVERY_STABILITY_MS: '60000',
    SHARD_RECOVERY_BATCH: '2',
    SHARD_ADOPT_MAX_FAILURES: '3',
    SHARD_ADOPT_BACKOFF_MS: '1000',
    SHARD_ADOPT_BACKOFF_MAX_MS: '4000',
    SHARD_READY_TIMEOUT_MS: '60000',
    SHARD_RESTART_COOLDOWN_MS: '60000',
};

const READY = 0;                  // discord.js Status.Ready
const WAITING_FOR_GUILDS = 6;     // discord.js Status.WaitingForGuilds
const DISCONNECTED = 5;           // discord.js Status.Disconnected

function recorder() {
    const lines = [];
    const push = level => (...args) => lines.push(`${level} ${args.join(' ')}`);
    return { lines, log: push('LOG'), warn: push('WARN'), error: push('ERR'), debug() {} };
}

function snowflake(index) {
    // A realistic 19-digit guild id: (id >> 22) % shardCount is deterministic.
    return String(1200000000000000000n + BigInt(index) * 120000000000000n);
}

/**
 * A runtime whose gateway behaves like the real one for the facts that matter:
 * `verify()` reports the discord.js wrapper status, `apply()` adopts shards with
 * that status, and `currentIds()` only ever lists live sockets.
 */
function makeNode({ role, store, clock, mode = 'ok', env = {} }) {
    const logs = recorder();
    const state = { mode, wrappers: new Map(), sockets: new Set() };
    const gateway = {
        supports: () => true,
        diagnose: () => ({ supported: true, pending: false, missing: [] }),
        currentIds: () => [...state.sockets].sort((a, b) => a - b),
        verify(shardId) {
            const id = Number(shardId);
            const attached = state.sockets.has(id);
            const wrapper = state.wrappers.get(id);
            const wrapperStatus = wrapper ? Number(wrapper.status) : (attached ? READY : null);
            return {
                shardId: id,
                attached,
                connected: attached,
                ready: attached && wrapperStatus === READY,
                socketStatus: attached ? 3 : 5,
                socketStatusName: attached ? 'ready' : 'closed',
                wrapperStatus,
                wrapperStatusName: wrapperStatus === READY ? 'ready'
                    : (wrapperStatus === WAITING_FOR_GUILDS ? 'waiting_for_guilds' : 'absent'),
                lastAckAt: null,
                resumedAt: null,
                readyAt: null,
            };
        },
        noteReady(shardId, { resumed = false } = {}) {
            const wrapper = state.wrappers.get(shardId);
            if (wrapper) wrapper.status = READY;
            assert.ok(resumed === true || resumed === false);
        },
        async apply(desired) {
            const want = [...new Set(desired.map(Number))].sort((a, b) => a - b);
            const removed = [...state.sockets].filter(id => !want.includes(id));
            for (const id of removed) {
                state.sockets.delete(id);
                const wrapper = state.wrappers.get(id);
                if (wrapper) wrapper.status = DISCONNECTED; // tombstone
            }
            const added = [];
            const pending = [];
            const errors = [];
            for (const id of want) {
                if (state.sockets.has(id)) continue;
                if (state.mode === 'fail') {
                    errors.push({ shardId: id, ok: false, reason: 'connect_failed', error: 'identify throttled' });
                    state.wrappers.set(id, { id, status: DISCONNECTED });
                    continue;
                }
                state.sockets.add(id);
                // `attached` mode: the socket is up but Discord has not sent the
                // READY/all-guilds confirmation, so the wrapper is not Ready.
                const status = state.mode === 'attached' ? WAITING_FOR_GUILDS : READY;
                state.wrappers.set(id, { id, status });
                added.push(id);
                if (status !== READY) pending.push(id);
            }
            return {
                supported: true,
                added,
                pending,
                removed,
                current: [...state.sockets].sort((a, b) => a - b),
                errors,
            };
        },
        async remove(shardId) {
            const id = Number(shardId);
            state.sockets.delete(id);
            const wrapper = state.wrappers.get(id);
            if (wrapper) wrapper.status = DISCONNECTED;
            return { ok: true, shardId: id };
        },
    };
    const guildCache = new Map();
    const client = {
        options: {},
        ws: { shards: state.wrappers },
        isReady: () => true,
        guilds: { cache: guildCache },
    };
    const runtime = createShardRuntime({
        env: { ...ENV, NODE_ROLE: role, ...env, ...(mode === 'fail' ? { SHARD_ADOPT_MAX_FAILURES: '2' } : {}) },
        store,
        logger: logs,
        client,
        gateway,
        now: () => clock.now,
    });
    return { role, runtime, gateway, client, logs, state, guildCache };
}

function makeFleet({ sn1Mode = 'ok', sn2Mode = 'ok', env = {} } = {}) {
    const clock = { now: 1_000_000 };
    const store = new MemoryShardStore({ now: () => clock.now });
    return {
        clock,
        store,
        // Full heartbeat rows (the in-memory store keeps only planner fields).
        rows: new Map(),
        nodes: new Map([
            ['sn1', makeNode({ role: 'sn1', store, clock, mode: sn1Mode, env })],
            ['sn2', makeNode({ role: 'sn2', store, clock, mode: sn2Mode, env })],
            ['sn3', makeNode({ role: 'sn3', store, clock, mode: 'ok', env })],
        ]),
    };
}

/** Publish a heartbeat row from the node's own telemetry (as nodeFailover does). */
function heartbeat(fleet, node, { ageMs = 0, stableSinceAgeMs = 10 ** 6 } = {}) {
    const telemetry = node.runtime.telemetry(node.client) || {};
    const full = {
        nodeName: node.role,
        pid: 1,
        ageMs,
        shardIds: telemetry.shardIds || [],
        // The dashboard reads these columns; the lifecycle block rides
        // `shard_timing`, exactly like production.
        shardReadyIds: telemetry.shardReadyIds || [],
        shardReady: telemetry.shardReady || 0,
        shardTotal: telemetry.shardTotal || 0,
        guildCount: telemetry.guilds && telemetry.guilds.total != null ? telemetry.guilds.total : null,
        memberCount: null,
        lifecycle: {
            ownership: { serving: telemetry.serving, idleReason: telemetry.idleReason },
            gateway: telemetry.gatewayShards
                ? {
                    attachedShardIds: telemetry.gatewayShards.attached,
                    readyCount: telemetry.gatewayShards.readyCount,
                    resumedCount: telemetry.gatewayShards.resumedCount,
                    connectedCount: telemetry.gatewayShards.connected,
                    lastReadyAt: telemetry.gatewayShards.lastReadyAt,
                    lastAckAt: telemetry.gatewayShards.lastAckAt,
                    shards: telemetry.gatewayShards.shards,
                }
                : null,
            guilds: telemetry.guilds
                ? {
                    available: telemetry.guilds.available,
                    unavailableCount: telemetry.guilds.unavailableCount,
                    unavailableIds: telemetry.guilds.unavailableIds,
                    byShard: telemetry.guilds.byShard,
                    syncedAt: telemetry.guilds.syncedAt,
                }
                : null,
            transfers: telemetry.transfers || null,
        },
        stableSinceAgeMs,
        heartbeatIntervalMs: 30000,
        maxShards: node.runtime.config.maxPerNode,
    };
    fleet.rows.set(node.role, full);
    fleet.store.setNode(node.role, {
        nodeName: node.role,
        pid: 1,
        ageMs,
        shardIds: full.shardIds,
        stableSinceAgeMs,
        maxShards: node.runtime.config.maxPerNode,
    });
}

/** Mark a node dead in both views the report reads. */
function deadNode(fleet, role, pid) {
    fleet.store.setNode(role, { nodeName: role, pid, ageMs: 10 * 60_000, shardIds: [], stableSinceAgeMs: 0 });
    fleet.rows.set(role, {
        nodeName: role, pid, ageMs: 10 * 60_000, shardIds: [], shardReadyIds: [],
        heartbeatIntervalMs: 30000, lifecycle: null, stableSinceAgeMs: 0,
    });
}

/** A row shaped like `dashboard/db.js` produces from `bot_node_status`. */
function nodeRow(fleet, role, { ageMs = 0 } = {}) {
    const row = (fleet.rows && fleet.rows.get(role))
        || (fleet.store.nodes && fleet.store.nodes.get(role))
        || {};
    const lifecycle = row.lifecycle || null;
    const gateway = lifecycle && lifecycle.gateway ? lifecycle.gateway : null;
    return {
        role,
        nodeName: row.nodeName || role,
        active: true,
        ageMs,
        shardIds: row.shardIds || [],
        shardReadyIds: row.shardReadyIds || [],
        shardReady: row.shardReady == null ? null : Number(row.shardReady),
        shardTotal: row.shardTotal == null ? null : Number(row.shardTotal),
        serving: lifecycle && lifecycle.ownership ? lifecycle.ownership.serving : null,
        idleReason: lifecycle && lifecycle.ownership ? lifecycle.ownership.idleReason : null,
        heartbeatIntervalMs: row.heartbeatIntervalMs || 30000,
        guildCount: row.guildCount == null ? null : Number(row.guildCount),
        attachedShardIds: gateway && gateway.attachedShardIds ? gateway.attachedShardIds : null,
        gateway: gateway
            ? {
                connectedCount: gateway.connectedCount,
                readyCount: gateway.readyCount,
                resumedCount: gateway.resumedCount,
                lastReadyAt: gateway.lastReadyAt,
                lastAckAt: gateway.lastAckAt,
                shards: gateway.shards || [],
            }
            : null,
        transfers: lifecycle ? lifecycle.transfers : null,
        gatewayShards: gateway && Array.isArray(gateway.shards) ? gateway.shards : null,
        guildsAvailable: lifecycle && lifecycle.guilds ? lifecycle.guilds.available : null,
        guildsUnavailable: lifecycle && lifecycle.guilds ? lifecycle.guilds.unavailableCount : null,
        unavailableGuildIds: lifecycle && lifecycle.guilds ? lifecycle.guilds.unavailableIds : null,
        guildCountsByShard: lifecycle && lifecycle.guilds ? lifecycle.guilds.byShard : null,
        guildSyncAt: lifecycle && lifecycle.guilds ? lifecycle.guilds.syncedAt : null,
        restart: null,
        adoption: { supported: true, pending: false, missing: [] },
    };
}

/** The guild ids that live on one shard (computed with Discord's own formula). */
function guildsForShard(shardId, guildIds) {
    return guildIds.filter(id => guildStatus.shardIdFor(id, 8) === shardId);
}

async function snapshot(fleet, guildIds, { ageMs = 0 } = {}) {
    const rows = ['sn1', 'sn2', 'sn3']
        .map(role => nodeRow(fleet, role, { ageMs: role === 'sn3' ? 10 * 60_000 : ageMs }));
    const assignments = await fleet.store.listAssignments();
    return guildStatus.buildNodeGuildReport({
        nodes: rows,
        assignments,
        guilds: guildIds,
        shardCount: 8,
        failureTimeoutMs: 90_000,
        recoveryStabilityMs: 60_000,
    });
}

/** Populate each node's guild cache from the shards its gateway is serving. */
function syncGuildCaches(fleet, guildIds, { unavailable = [] } = {}) {
    for (const node of fleet.nodes.values()) {
        node.guildCache.clear();
        for (const shardId of node.state.sockets) {
            for (const guildId of guildsForShard(shardId, guildIds)) {
                node.guildCache.set(guildId, {
                    id: guildId,
                    shardId,
                    available: !unavailable.includes(guildId),
                });
            }
        }
    }
}

async function boot(fleet) {
    for (const role of ['sn1', 'sn2', 'sn3']) {
        const node = fleet.nodes.get(role);
        const claim = await node.runtime.claim();
        node.state.sockets = new Set(claim.shardIds);
        node.state.wrappers.clear();
        for (const id of claim.shardIds) node.state.wrappers.set(id, { id, status: READY });
        heartbeat(fleet, node);
    }
}

// ── 1. Gateway: attachment is not readiness ────────────────────────────────

test('gateway: an adopted shard is only READY once discord.js marks the wrapper Ready', async () => {
    const wrappers = new Map();
    const sockets = new Map();
    const strategy = {
        shards: sockets,
        async spawn(ids) {
            for (const id of ids) {
                sockets.set(id, {
                    id,
                    status: 3,
                    async connect() { /* resolves on the ws Ready */ },
                    async destroy() { this.destroyed = true; },
                });
            }
        },
    };
    const client = { ws: { shards: wrappers, _ws: { strategy } }, guilds: { cache: new Map() }, emit() {} };
    const controller = new ShardGatewayController({
        client,
        logger: { log() {}, warn() {}, error() {} },
        delayMs: 0,
        readyTimeoutMs: 5000,
    });
    class FakeShard {
        constructor(manager, id) { this.manager = manager; this.id = id; this.status = 1; this.listeners = new Map(); }
        on(event, fn) { this.listeners.set(event, fn); return this; }
        emit(event, ...args) { const fn = this.listeners.get(event); if (fn) fn(...args); }
    }
    controller.ShardClass = FakeShard;

    // Discord has not sent READY yet: the socket is up, the wrapper is not Ready.
    const applying = await controller.apply([3]);
    assert.deepEqual(applying.added, [3], 'the socket is attached');
    assert.deepEqual(applying.pending, [3], 'apply() reports it as pending, never as recovered');
    assert.equal(controller.verify(3).ready, false, 'but the shard is NOT recovered yet');
    assert.equal(controller.verify(3).wrapperStatusName, 'connecting');

    // Discord confirms: all guilds delivered → wrapper Ready.
    wrappers.get(3).status = READY;
    const verified = controller.verify(3);
    assert.equal(verified.ready, true);
    assert.equal(controller.shardDiagnostics().ready, 1);
    assert.deepEqual(controller.shardDiagnostics().readyShardIds || [3], [3]);
});

test('gateway: waitForReady resolves on READY and times out honestly otherwise', async () => {
    const wrappers = new Map();
    const sockets = new Map();
    const strategy = {
        shards: sockets,
        async spawn(ids) { for (const id of ids) sockets.set(id, { id, status: 3, async connect() {}, async destroy() {} }); },
    };
    const client = { ws: { shards: wrappers, _ws: { strategy } }, guilds: { cache: new Map() }, emit() {} };
    const controller = new ShardGatewayController({
        client,
        logger: { log() {}, warn() {}, error() {} },
        delayMs: 0,
        readyTimeoutMs: 500,
    });
    class FakeShard {
        constructor(manager, id) { this.manager = manager; this.id = id; this.status = 1; this.listeners = new Map(); }
        on(event, fn) { this.listeners.set(event, fn); return this; }
        emit(event, ...args) { const fn = this.listeners.get(event); if (fn) fn(...args); }
    }
    controller.ShardClass = FakeShard;

    await controller.add(5);
    const timedOut = await controller.waitForReady(5, 150);
    assert.equal(timedOut.ready, false);
    assert.equal(timedOut.reason, 'ready_timeout');

    setTimeout(() => { wrappers.get(5).status = READY; }, 50);
    const done = await controller.waitForReady(5, 2000);
    assert.equal(done.ready, true);
});

// ── 2. A transfer stays PENDING until READY, then verifies ─────────────────

test('a transferred shard stays a PENDING transfer until Discord confirms READY', async () => {
    const fleet = makeFleet({ sn1Mode: 'attached', env: { SHARD_READY_TIMEOUT_MS: '600000' } });
    await boot(fleet);
    const sn1 = fleet.nodes.get('sn1');

    // Everything is up at boot; now sn3 disappears and sn1 takes its shards.
    await fleet.store.release([2, 5], { role: 'sn3' });
    for (const role of ['sn1', 'sn2']) heartbeat(fleet, fleet.nodes.get(role));
    deadNode(fleet, 'sn3', 2);

    for (let step = 0; step < 4; step += 1) {
        fleet.clock.now += 30_000;
        for (const role of ['sn1', 'sn2']) {
            await fleet.nodes.get(role).runtime.reconcile({ full: true });
            heartbeat(fleet, fleet.nodes.get(role));
        }
    }

    const telemetry = sn1.runtime.telemetry(sn1.client);
    const transferred = telemetry.transfers.pendingShardIds;
    assert.ok(transferred.length > 0, 'the claimed shards are published as PENDING transfers');
    assert.equal(telemetry.transfers.completed.length, 0, 'nothing is reported as a completed transfer yet');
    for (const shardId of transferred) {
        assert.ok(!telemetry.shardReadyIds.includes(shardId), 'a pending transfer is never published as READY');
        assert.ok(telemetry.shardIds.includes(shardId), 'but ownership is published, so the planner keeps it here');
    }
    assert.match(sn1.logs.lines.join('\n'), /awaiting READY/, 'the log says the shard is attached but not serving');

    // Guild status: the transferred shards' guilds are offline with a reason that
    // names the transfer, not a vague "degraded".
    const guildIds = Array.from({ length: 70 }, (_, i) => snowflake(i));
    syncGuildCaches(fleet, guildIds);
    const report = await snapshot(fleet, guildIds);
    const onTransfer = guildIds.filter(id => transferred.includes(guildStatus.shardIdFor(id, 8)));
    const rows = report.guilds.filter(g => onTransfer.includes(g.guildId));
    assert.ok(rows.length > 0);
    for (const row of rows) {
        assert.equal(row.status, 'offline', 'not online before READY');
        assert.equal(row.reason, 'shard_transfer_pending');
        assert.equal(row.ownerRole, 'sn1');
    }

    // Discord finally confirms READY for those shards.
    for (const shardId of transferred) {
        sn1.state.wrappers.get(shardId).status = READY;
        sn1.runtime.noteGatewayEvent('ready', shardId, { guildCount: 1 });
    }
    fleet.clock.now += 30_000;
    await sn1.runtime.reconcile({ full: true });
    heartbeat(fleet, sn1);

    const after = sn1.runtime.telemetry(sn1.client);
    assert.deepEqual(after.transfers.pendingShardIds, [], 'the verification pass completes the transfer');
    assert.ok(after.transfers.completed.length >= transferred.length);
    assert.ok(after.transfers.completed.every(t => t.via === 'ready' || t.via === 'verify'));
    for (const shardId of transferred) assert.ok(after.shardReadyIds.includes(shardId));

    syncGuildCaches(fleet, guildIds);
    const recovered = (await snapshot(fleet, guildIds)).guilds.filter(g => onTransfer.includes(g.guildId));
    for (const row of recovered) {
        assert.equal(row.status, 'online');
        assert.equal(row.reason, 'ready');
    }
});

test('a missing READY event cannot strand a served shard: the verify pass completes it', async () => {
    const fleet = makeFleet({ sn1Mode: 'attached' });
    await boot(fleet);
    const sn1 = fleet.nodes.get('sn1');
    sn1.state.mode = 'attached';

    // Claim a shard directly through the runtime's adoption path.
    await fleet.store.release([2], { role: 'sn3' });
    deadNode(fleet, 'sn3', 3);
    for (const role of ['sn1', 'sn2']) heartbeat(fleet, fleet.nodes.get(role));
    fleet.clock.now += 30_000;
    for (const role of ['sn1', 'sn2']) {
        await fleet.nodes.get(role).runtime.reconcile({ full: true });
        heartbeat(fleet, fleet.nodes.get(role));
    }
    const pending = sn1.runtime.telemetry(sn1.client).transfers.pendingShardIds;
    assert.ok(pending.length > 0);

    // Discord is Ready now, but the `shardReady` event was never delivered.
    for (const shardId of pending) sn1.state.wrappers.get(shardId).status = READY;
    fleet.clock.now += 30_000;
    await sn1.runtime.reconcile({ full: true });

    const after = sn1.runtime.telemetry(sn1.client);
    assert.deepEqual(after.transfers.pendingShardIds, []);
    assert.ok(after.transfers.completed.some(t => t.via === 'verify'), 'completed by verification, not by the event');
});

// ── 3. Never READY → retried, then released (never "recovered") ────────────

test('a shard attached but never READY is re-adopted after the timeout and released after the bounded retries', async () => {
    const fleet = makeFleet({ sn1Mode: 'attached' });
    await boot(fleet);
    const sn1 = fleet.nodes.get('sn1');

    await fleet.store.release([2], { role: 'sn3' });
    deadNode(fleet, 'sn3', 3);
    for (const role of ['sn1', 'sn2']) heartbeat(fleet, fleet.nodes.get(role));

    // Stay in `attached` (never READY) for longer than SHARD_READY_TIMEOUT_MS,
    // across the configured attempt budget.
    for (let step = 0; step < 12; step += 1) {
        fleet.clock.now += 30_000;
        for (const role of ['sn1', 'sn2']) {
            await fleet.nodes.get(role).runtime.reconcile({ full: true });
            heartbeat(fleet, fleet.nodes.get(role));
        }
    }

    const logs = sn1.logs.lines.join('\n');
    assert.match(logs, /attached but not READY after \d+s/, 'the stale adoption is detected');
    assert.match(logs, /re-adopting from scratch/);
    assert.match(logs, /could not be adopted after 3 attempt\(s\) — releasing them/, 'bounded retries, then a peer');

    const telemetry = sn1.runtime.telemetry(sn1.client);
    assert.ok(telemetry.transfers.failedCount > 0, 'the failure is recorded for the status surfaces');
    assert.equal(telemetry.transfers.failed[0].shardId, 2);
    assert.match(String(telemetry.transfers.failed[0].reason), /ready_timeout|adopt_failed/);
    assert.ok(!telemetry.shardReadyIds.includes(2), 'never reported as READY');

    // Ownership moved to the only other healthy node, and it is the sole owner.
    const rows = (await fleet.store.listAssignments()).filter(r => r.shardId === 2);
    assert.equal(rows.length, 1, 'one registry row per shard');
    assert.notEqual(rows[0].ownerRole, 'sn1', 'the node that could not serve it no longer owns it');
    // …and it must not immediately re-claim it: that is the release -> claim ->
    // fail loop with a registry write per pass.
    assert.ok(telemetry.releasedShards.some(r => r.shardId === 2), 'the release is published with a cooldown');
    assert.ok(telemetry.releasedShards.find(r => r.shardId === 2).retryAfterMs > 0);

    // Guilds on the released shard are offline with a reason that says the truth.
    const guildIds = Array.from({ length: 40 }, (_, i) => snowflake(i));
    syncGuildCaches(fleet, guildIds);
    const report = await snapshot(fleet, guildIds);
    const mine = report.guilds.filter(g => g.shardId === 2);
    assert.ok(mine.length > 0);
    for (const row of mine) {
        assert.equal(row.status, 'offline');
        assert.equal(row.reason, 'shard_unowned', 'an unserved shard is reported as unowned, never online');
    }
    assert.equal(report.totals.guilds, guildIds.length, 'all guilds still accounted for');
});

// ── 4. RESUMED is operational ─────────────────────────────────────────────

test('RESUMED counts as serving: a resumed shard completes its transfer', async () => {
    const fleet = makeFleet({ sn1Mode: 'attached', sn2Mode: 'attached', env: { SHARD_READY_TIMEOUT_MS: '600000' } });
    await boot(fleet);
    const sn1 = fleet.nodes.get('sn1');

    await fleet.store.release([5], { role: 'sn3' });
    deadNode(fleet, 'sn3', 4);
    for (const role of ['sn1', 'sn2']) heartbeat(fleet, fleet.nodes.get(role));
    fleet.clock.now += 30_000;
    for (const role of ['sn1', 'sn2']) {
        await fleet.nodes.get(role).runtime.reconcile({ full: true });
        heartbeat(fleet, fleet.nodes.get(role));
    }

    const ownerRole = (await fleet.store.listAssignments()).find(r => Number(r.shardId) === 5).ownerRole;
    const owner = fleet.nodes.get(ownerRole);
    const pending = owner.runtime.telemetry(owner.client).transfers.pendingShardIds;
    assert.ok(pending.includes(5), 'shard 5 is a pending transfer on its new owner');

    // Discord resumed the session: no READY payload, just RESUMED.
    owner.state.wrappers.get(5).status = READY;
    owner.runtime.noteGatewayEvent('resumed', 5, { guildCount: 3 });

    const after = owner.runtime.telemetry(owner.client);
    assert.deepEqual(after.transfers.pendingShardIds, []);
    assert.equal(after.transfers.completed[0].via, 'resumed');
    assert.ok(after.gatewayShards.resumed.includes(5), 'the shard is reported as RESUMED');
    assert.equal(sn1.runtime.telemetry(sn1.client).transfers.pendingShardIds.includes(5), false,
        'sn1 does not claim a completed transfer it does not own');
});

// ── 5. Guild availability comes from runtime facts ─────────────────────────

test('a guild the owner reports as unavailable is offline even on a READY shard', async () => {
    const fleet = makeFleet();
    await boot(fleet);
    const guildIds = Array.from({ length: 70 }, (_, i) => snowflake(i));
    const sn1Shard = fleet.nodes.get('sn1').state.sockets.values().next().value;
    const victim = guildsForShard(sn1Shard, guildIds)[0];
    assert.ok(victim, 'the shard has guilds');

    syncGuildCaches(fleet, guildIds, { unavailable: [victim] });
    for (const role of ['sn1', 'sn2', 'sn3']) heartbeat(fleet, fleet.nodes.get(role));

    const report = await snapshot(fleet, guildIds);
    const row = report.guilds.find(g => g.guildId === victim);
    assert.equal(row.status, 'offline', 'a READY shard does not make an unavailable guild reachable');
    assert.equal(row.reason, 'guild_unavailable');
    assert.equal(row.ownerRole, 'sn1');
    assert.equal(row.shardId, sn1Shard);

    // Everything else on that shard is still online: no false negatives.
    const sameShard = report.guilds.filter(g => g.shardId === sn1Shard && g.guildId !== victim);
    assert.ok(sameShard.every(g => g.status === 'online'));
});

test('the per-shard guild cache is the evidence when readiness is unknown', async () => {
    const fleet = makeFleet();
    await boot(fleet);
    const guildIds = Array.from({ length: 70 }, (_, i) => snowflake(i));

    // A node that publishes no per-shard readiness (older build) but does publish
    // its per-shard guild counts.
    const rows = ['sn1', 'sn2', 'sn3'].map(role => {
        const row = nodeRow(fleet, role);
        row.shardReadyIds = null;
        row.shardReady = null;
        row.guildCountsByShard = null;
        const owned = row.shardIds;
        const covered = owned.flatMap(id => guildsForShard(id, guildIds));
        row.guildCount = covered.length;
        row.guildCountsByShard = Object.fromEntries(owned.map(id => [id, guildsForShard(id, guildIds).length]));
        return row;
    });

    const full = guildStatus.buildNodeGuildReport({ nodes: rows, guilds: guildIds, shardCount: 8 });
    assert.ok(full.guilds.every(g => g.status === 'online'), 'a complete per-shard cache is inferred online');
    assert.ok(full.guilds.every(g => g.reason === 'guild_cache_complete'));
    assert.equal(full.guilds.filter(g => g.confidence === 'inferred').length, guildIds.length);

    // One shard's cache is short by one guild: only THAT shard stays unknown.
    const shortShard = rows[0].shardIds[0];
    rows[0].guildCountsByShard[shortShard] -= 1;
    rows[0].guildCount -= 1;
    const partial = guildStatus.buildNodeGuildReport({ nodes: rows, guilds: guildIds, shardCount: 8 });
    const short = partial.guilds.filter(g => g.shardId === shortShard);
    assert.ok(short.length > 0);
    assert.ok(short.every(g => g.status === 'unknown'), 'a short shard is not inferred online');
    assert.ok(partial.guilds.filter(g => g.shardId !== shortShard).every(g => g.status === 'online'));
});

test('a healthy node with a not-serving runtime never marks its guilds online', () => {
    const guildIds = Array.from({ length: 4 }, (_, i) => snowflake(i));
    const shardId = guildStatus.shardIdFor(guildIds[0], 8);
    const rows = [{
        role: 'sn1', nodeName: 'sn1', active: true, ageMs: 0, heartbeatIntervalMs: 30000,
        shardIds: [shardId], shardReadyIds: null, shardReady: null, shardTotal: 1,
        serving: false, idleReason: 'gateway_lost', guildCount: 4,
    }, {
        role: 'sn2', nodeName: 'sn2', active: true, ageMs: 0, heartbeatIntervalMs: 30000,
        shardIds: [], shardReadyIds: [], shardReady: 0, shardTotal: 0, serving: false, idleReason: 'no_shards',
    }, {
        role: 'sn3', nodeName: 'sn3', active: true, ageMs: 0, heartbeatIntervalMs: 30000,
        shardIds: [], shardReadyIds: [], shardReady: 0, shardTotal: 0, serving: false, idleReason: 'no_shards',
    }];
    const report = guildStatus.buildNodeGuildReport({ nodes: rows, guilds: guildIds, shardCount: 8 });
    const mine = report.guilds.filter(g => g.shardId === shardId);
    assert.ok(mine.length > 0);
    assert.ok(mine.every(g => g.status === 'offline'));
    assert.ok(mine.every(g => g.reason === 'node_not_serving'));
});

// ── 6. The production report: all 70 guilds accounted for ─────────────────

test('production report: 70 guilds accounted for, offline attributed to their owner + shard', async () => {
    const fleet = makeFleet({ sn1Mode: 'attached', env: { SHARD_READY_TIMEOUT_MS: '600000' } });
    await boot(fleet);

    // 70 guilds spread over the 8 shards.
    const guildIds = Array.from({ length: 70 }, (_, i) => snowflake(i));
    const perShard = new Map();
    for (const id of guildIds) {
        const shardId = guildStatus.shardIdFor(id, 8);
        perShard.set(shardId, (perShard.get(shardId) || 0) + 1);
    }

    // sn3 dies; sn1/sn2 absorb shards 2 and 5.
    await fleet.store.release([2, 5], { role: 'sn3' });
    deadNode(fleet, 'sn3', 9);
    for (const role of ['sn1', 'sn2']) heartbeat(fleet, fleet.nodes.get(role));
    for (let step = 0; step < 3; step += 1) {
        fleet.clock.now += 30_000;
        for (const role of ['sn1', 'sn2']) {
            await fleet.nodes.get(role).runtime.reconcile({ full: true });
            heartbeat(fleet, fleet.nodes.get(role));
        }
    }

    const assignments = await fleet.store.listAssignments();
    const owners = new Map(assignments.map(r => [Number(r.shardId), r.ownerRole]));
    for (const shardId of [2, 5]) assert.ok(['sn1', 'sn2'].includes(owners.get(shardId)), 'transferred');

    syncGuildCaches(fleet, guildIds);
    const report = await snapshot(fleet, guildIds);

    assert.equal(report.totals.guilds, 70, 'every guild is accounted for');
    assert.equal(report.totals.unknown, 0);
    const accounted = report.totals.online + report.totals.offline + report.totals.unknown;
    assert.equal(accounted, 70);

    // Every offline guild names its owner, its shard and a reason.
    for (const row of report.guilds.filter(g => g.status === 'offline')) {
        assert.ok(row.ownerRole, 'offline guild has an owner');
        assert.ok(Number.isInteger(row.shardId), 'offline guild has a shard');
        assert.ok(row.reason, 'offline guild has a reason');
    }
    // The offline set is exactly the guilds on the shards awaiting READY.
    const pendingShards = new Set();
    for (const role of ['sn1', 'sn2']) {
        const t = fleet.nodes.get(role).runtime.telemetry(fleet.nodes.get(role).client);
        for (const id of t.transfers.pendingShardIds) pendingShards.add(id);
    }
    const expectedOffline = guildIds.filter(id => pendingShards.has(guildStatus.shardIdFor(id, 8)));
    const actualOffline = report.guilds.filter(g => g.status === 'offline').map(g => g.guildId).sort();
    assert.deepEqual(actualOffline, expectedOffline.sort(), 'offline == guilds on shards not yet READY');
    assert.ok(report.totals.offline > 0, 'the transferred shards are honestly offline');

    // Discord confirms READY for the transferred shards → those guilds recover
    // automatically, and nothing else moves.
    for (const role of ['sn1', 'sn2']) {
        const node = fleet.nodes.get(role);
        const t = node.runtime.telemetry(node.client);
        for (const shardId of t.transfers.pendingShardIds) {
            node.state.wrappers.get(shardId).status = READY;
            node.runtime.noteGatewayEvent('ready', shardId);
        }
        fleet.clock.now += 30_000;
        await node.runtime.reconcile({ full: true });
        heartbeat(fleet, node);
    }
    syncGuildCaches(fleet, guildIds);
    const recovered = await snapshot(fleet, guildIds);
    assert.equal(recovered.totals.guilds, 70);
    assert.equal(recovered.totals.offline, 0, 'every guild is served once READY is confirmed');
    assert.equal(recovered.totals.online, 70);
    for (const row of recovered.guilds) {
        assert.equal(row.reason, 'ready');
        assert.equal(row.confidence, 'observed', 'online is observed, never inferred');
    }
});

// ── 7. Duplicate ownership stays impossible during a stuck transfer ────────

test('no duplicate ownership while a transfer is stuck (two survivors racing)', async () => {
    const fleet = makeFleet({ sn1Mode: 'attached' });
    await boot(fleet);
    await fleet.store.release([2], { role: 'sn3' });
    deadNode(fleet, 'sn3', 7);
    for (const role of ['sn1', 'sn2']) heartbeat(fleet, fleet.nodes.get(role));

    for (let step = 0; step < 4; step += 1) {
        fleet.clock.now += 30_000;
        await Promise.all(['sn1', 'sn2'].map(async (role) => {
            await fleet.nodes.get(role).runtime.reconcile({ full: true });
            heartbeat(fleet, fleet.nodes.get(role));
        }));
    }

    const rows = (await fleet.store.listAssignments()).filter(r => r.shardId === 2);
    assert.equal(rows.length, 1, 'one registry row per shard');
    const owners = ['sn1', 'sn2'].filter(role => {
        const t = fleet.nodes.get(role).runtime.telemetry(fleet.nodes.get(role).client);
        return (t.shardIds || []).includes(2);
    });
    assert.equal(owners.length, 1, 'exactly one runtime owns the shard');
});
