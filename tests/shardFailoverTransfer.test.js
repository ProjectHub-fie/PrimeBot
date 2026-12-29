'use strict';

/**
 * Failover shard transfer: from "a peer stopped heartbeating" to "a surviving
 * process is READY for that shard".
 *
 * Production report this pins (8 shards, three clusters):
 *
 *   Cluster 1  Online   31 guilds   31 online   0 offline   Serving
 *   Cluster 2  Offline   8 guilds    0 online   8 offline   Offline
 *   Cluster 3  Online   31 guilds   31 online   0 offline   Serving
 *
 * Cluster 2 was correctly detected as dead, but its 8 guilds never came back.
 * The registry half was never the problem: with a dead owner, the planner and
 * the atomic claim hand its shards to the survivors within one lease (scenario
 * 1 below runs exactly that on the REAL coordinator/planner). What failed was
 * the runtime half, and these scenarios pin the three defects that produced the
 * observed state:
 *
 *   A. `gateway.add()` awaited `WebSocketShard.connect()` with no timeout. That
 *      promise waits for READY/RESUMED and never rejects on a hung handshake, so
 *      `apply()` never resolved, the runtime's `reconciling` flag stayed set, and
 *      the node stopped reconciling AND renewing — peers then stole shards from a
 *      healthy node. (scenario 6)
 *   B. A failed adoption released the shard immediately, so two survivors
 *      ping-ponged it: claim → fail → release → claim → fail …, one DB write per
 *      loop, no guild ever served. (scenario 3)
 *   C. With runtime adoption unavailable, a node refused to claim at all, so a
 *      dead node's shards were stranded forever. The supported lifecycle is a
 *      restart with the new shard set. (scenario 7)
 */

const test = require('node:test');
const assert = require('node:assert');

const { resolveShardConfig } = require('../utils/sharding/config');
const { ShardCoordinator, MemoryShardStore } = require('../utils/sharding/coordinator');
const { createShardRuntime } = require('../utils/sharding/runtime');
const { ShardGatewayController } = require('../utils/sharding/gateway');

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
    SHARD_RESTART_COOLDOWN_MS: '60000',
};

function recorder() {
    const lines = [];
    const push = level => (...args) => lines.push(`${level} ${args.join(' ')}`);
    return { lines, log: push('LOG'), warn: push('WARN'), error: push('ERR'), debug() {} };
}

/**
 * One node of the fleet: a REAL runtime (real planner + coordinator + adoption
 * path) with a controllable gateway and client.
 */
function makeNode({ role, store, clock, env = {}, gatewayMode = 'ok' }) {
    const logs = recorder();
    const state = { mode: gatewayMode, adopted: new Set(), applyCalls: 0 };
    const gateway = {
        supports: () => state.mode !== 'unsupported',
        currentIds: () => [...state.adopted].sort((a, b) => a - b),
        diagnose: () => ({ supported: state.mode !== 'unsupported', missing: state.mode === 'unsupported' ? ['strategy.spawn'] : [] }),
        async apply(desired) {
            state.applyCalls += 1;
            const want = [...new Set(desired.map(Number))].sort((a, b) => a - b);
            const removed = [...state.adopted].filter(id => !want.includes(id));
            for (const id of removed) state.adopted.delete(id);
            const added = [];
            const errors = [];
            for (const id of want) {
                if (state.adopted.has(id)) continue;
                if (state.mode === 'fail') {
                    errors.push({ shardId: id, ok: false, reason: 'connect_failed', error: 'identify throttled' });
                    continue;
                }
                if (state.mode === 'hang') {
                    // The real controller now bounds this; a hang is reported as a
                    // timeout failure instead of freezing the reconcile loop.
                    errors.push({ shardId: id, ok: false, reason: 'connect_timeout', error: 'connect(3) timed out after 30000ms' });
                    continue;
                }
                state.adopted.add(id);
                added.push(id);
            }
            for (const id of removed) {
                const entry = client.ws.shards.get(id);
                if (entry) client.ws.shards.delete(id);
            }
            for (const id of added) client.ws.shards.set(id, { id, status: 0 });
            return { supported: state.mode !== 'unsupported', added, removed, current: [...state.adopted].sort((a, b) => a - b), errors };
        },
    };
    const client = {
        options: {},
        ws: { shards: new Map() },
        isReady: () => true,
    };
    const runtime = createShardRuntime({
        env: { ...ENV, NODE_ROLE: role, ...env },
        store,
        logger: logs,
        client,
        gateway,
        now: () => clock.now,
    });
    return { role, runtime, gateway, client, logs, state };
}

/**
 * Publish a node's heartbeat row from the runtime's own telemetry — the same
 * source `nodeFailover.setShardProvider` uses in production, so "owned but not
 * yet adopted" is published exactly as the bot publishes it.
 */
function heartbeat(store, node, { ageMs = 0, shardIds = null, stableSinceAgeMs = 10 ** 6 } = {}) {
    const telemetry = node.runtime.telemetry(node.client);
    const ids = shardIds == null ? (telemetry && telemetry.shardIds) || [] : shardIds;
    store.setNode(node.role, {
        nodeName: node.role,
        pid: 1,
        ageMs,
        shardIds: ids,
        stableSinceAgeMs,
        maxShards: node.runtime.config.maxPerNode,
    });
}

function makeFleet(env = {}) {
    const clock = { now: 1_000_000 };
    const store = new MemoryShardStore({ now: () => clock.now });
    const nodes = new Map();
    for (const role of ['sn1', 'sn2', 'sn3']) {
        nodes.set(role, makeNode({ role, store, clock, env }));
    }
    return { clock, store, nodes };
}

/**
 * Claim + heartbeat for every live node, in a stable order.
 *
 * A node applies its claimed shard set at login (`client.options.shards`), so a
 * claim here also means "this process has a gateway session for those shards".
 * Publishing `shardIds: []` instead would tell the planner the node serves
 * nothing, which is a different (and misleading) state.
 */
async function round(fleet, roles, { advanceMs = 0 } = {}) {
    fleet.clock.now += advanceMs;
    for (const role of roles) {
        const node = fleet.nodes.get(role);
        const claim = await node.runtime.claim();
        applyAtLogin(node, claim.shardIds);
        heartbeat(fleet.store, node);
    }
}

/** The shard set a process got from `client.options.shards` at login. */
function applyAtLogin(node, shardIds) {
    node.state.adopted = new Set(shardIds);
    node.client.ws.shards.clear();
    for (const id of shardIds) node.client.ws.shards.set(id, { id, status: 0 });
}

// ── 1. Complete node failure → the survivors claim its shards ───────────────

test('complete node failure: the survivors claim the dead node\'s shards from the registry', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);

    const before = await fleet.store.listAssignments();
    const byRole = role => before.filter(r => r.ownerRole === role).map(r => r.shardId).sort((a, b) => a - b);
    assert.deepEqual(byRole('sn1'), [0, 3, 6], 'the 8-shard plan is balanced 3/3/2');
    assert.deepEqual(byRole('sn2'), [1, 4, 7]);
    assert.deepEqual(byRole('sn3'), [2, 5]);
    assert.equal(before.length, 8, 'all 8 shards are owned');

    // sn2 stops heartbeating entirely (process gone, not "slow").
    const lost = byRole('sn2');
    for (const step of [1, 2]) {
        await round(fleet, ['sn1', 'sn3'], { advanceMs: 60_000 });
    }

    const after = await fleet.store.listAssignments();
    const owners = new Map(after.map(r => [r.shardId, r.ownerRole]));
    assert.equal(after.length, 8, 'the shard count never changes');
    for (const shardId of lost) {
        assert.notEqual(owners.get(shardId), 'sn2', `shard ${shardId} must leave the dead node`);
        assert.ok(['sn1', 'sn3'].includes(owners.get(shardId)), `shard ${shardId} is served by a survivor`);
    }
    const counts = ['sn1', 'sn3'].map(role => after.filter(r => r.ownerRole === role).length).sort();
    assert.deepEqual(counts, [4, 4], 'the dead node\'s 2 shards are split over the survivors, not piled on one');
});

// ── 2. Successful transfer, end to end through the runtime ──────────────────

test('successful transfer: database ownership and runtime adoption agree, and the transfer is logged', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    for (const role of ['sn1', 'sn2', 'sn3']) {
        const node = fleet.nodes.get(role);
        await node.runtime.reconcile({ full: true });
        heartbeat(fleet.store, node);
    }

    // sn2 dies. The survivors must adopt its shards at runtime, not just in the DB.
    for (const step of [1, 2]) {
        for (const role of ['sn1', 'sn3']) {
            fleet.clock.now += 60_000;
            const node = fleet.nodes.get(role);
            const result = await node.runtime.reconcile({ full: true });
            heartbeat(fleet.store, node);
            if (result && result.added && result.added.length) {
                for (const shardId of result.added) {
                    node.runtime.noteGatewayEvent('ready', shardId, { guildCount: 4 });
                }
            }
        }
    }

    const rows = await fleet.store.listAssignments();
    for (const role of ['sn1', 'sn3']) {
        const node = fleet.nodes.get(role);
        const owned = rows.filter(r => r.ownerRole === role).map(r => r.shardId).sort((a, b) => a - b);
        assert.deepEqual([...node.state.adopted].sort((a, b) => a - b), owned,
            `${role} must have a gateway session for exactly the shards the registry gives it`);
        assert.ok(owned.length > 3, `${role} took over at least one of the dead node's shards`);
    }
    const all = [...fleet.nodes.get('sn1').state.adopted, ...fleet.nodes.get('sn3').state.adopted].sort((a, b) => a - b);
    assert.deepEqual(all, [0, 1, 2, 3, 4, 5, 6, 7], 'all 8 shards are served by the two survivors');

    const logs = [...fleet.nodes.get('sn1').logs.lines, ...fleet.nodes.get('sn3').logs.lines].join('\n');
    assert.match(logs, /\[SHARD-TRANSFER] shard \d+ db=owned epoch=\d+ old=sn2 new=sn[13]/, 'the DB assignment result is logged with old and new owner');
    assert.match(logs, /\[SHARD-TRANSFER] shard \d+ runtime=adopted/, 'the runtime adoption result is logged');
    assert.match(logs, /\[SHARD-TRANSFER] complete: shard \d+ old=sn2 new=sn[13]/, 'completion is logged only when the shard is READY');
});

// ── 3. DB updated but the runtime cannot adopt it ──────────────────────────

test('adoption failure keeps ownership with backoff instead of ping-ponging the shard', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    sn1.state.mode = 'fail'; // this node's gateway cannot adopt anything

    const releases = [];
    const realRelease = fleet.store.release.bind(fleet.store);
    fleet.store.release = async (shardIds, options) => {
        releases.push(...shardIds.map(Number));
        return realRelease(shardIds, options);
    };

    const step = async () => {
        fleet.clock.now += 60_000;
        let taken = [];
        for (const role of ['sn1', 'sn3']) {
            const node = fleet.nodes.get(role);
            if (role === 'sn1') {
                const result = await node.runtime.reconcile({ full: true });
                taken = (result && result.added) || [];
            }
            heartbeat(fleet.store, node);
        }
        return taken;
    };

    // The dead node's lease must lapse (90 s) before a survivor may claim it.
    let claimed = [];
    for (let attempt = 0; attempt < 3 && claimed.length === 0; attempt += 1) {
        claimed = await step();
    }
    assert.equal(claimed.length > 0, true, 'sn1 claims one of the dead node\'s shards');
    const shardId = claimed[0];
    const stateOf = () => Object.values(sn1.runtime.adoptionState).find(e => e.shardId === shardId) || {};

    assert.equal(stateOf().attempts, 1, 'the first failed adoption is counted');
    assert.ok(stateOf().nextAttemptAt > 0, 'the next attempt is scheduled with backoff');
    assert.equal(releases.length, 0, 'a single failed adoption must NOT release the shard');

    await step();
    assert.equal(stateOf().attempts, 2, 'the second attempt is counted after the backoff');
    assert.equal(releases.length, 0, 'two failures still keep ownership — a peer would fail identically');

    const logs = sn1.logs.lines.join('\n');
    assert.match(logs, /\[SHARD-TRANSFER] shard \d+ runtime=adopt_failed attempt=1\/3 reason=connect_failed/,
        'the failure names the attempt and the reason');
    assert.match(logs, /keeping ownership, retry in \d+s/, 'ownership is retained while backing off');

    // Only the bounded third failure offers the shard to a peer.
    await step();
    assert.deepEqual([...new Set(releases)], [shardId], 'the shard is released exactly once, after the bound');
});

test('a shard that can never be adopted is released once, after the bounded retries', async () => {
    const fleet = makeFleet({ SHARD_ADOPT_MAX_FAILURES: '2', SHARD_ADOPT_BACKOFF_MS: '1000' });
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    sn1.state.mode = 'fail';

    const released = [];
    const realRelease = fleet.store.release.bind(fleet.store);
    fleet.store.release = async (shardIds, options) => {
        released.push(...shardIds.map(Number));
        return realRelease(shardIds, options);
    };

    for (let step = 0; step < 6; step += 1) {
        fleet.clock.now += 30_000;
        for (const role of ['sn1', 'sn3']) {
            const node = fleet.nodes.get(role);
            if (role === 'sn1') await node.runtime.reconcile({ full: true });
            heartbeat(fleet.store, node);
        }
    }

    assert.ok(released.length > 0, 'after the bounded retries the shard is offered to a peer');
    const unique = [...new Set(released)];
    assert.equal(released.length, unique.length, 'each shard is released exactly once, never repeatedly');
    assert.match(sn1.logs.lines.join('\n'), /could not be adopted after 2 attempt\(s\) — releasing them/);
    assert.match(sn1.logs.lines.join('\n'), /\[SHARD-TRANSFER] failed: shard \d+ old=sn2 new=sn1 — adopted=false after 2 attempt/);
});

// ── 4. Duplicate ownership prevention ──────────────────────────────────────

test('duplicate ownership: two survivors racing for the same shard cannot both own it', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    for (const step of [1, 2]) await round(fleet, ['sn1', 'sn3'], { advanceMs: 60_000 });

    // Refresh both survivors' leases so the shard under test is unambiguously live.
    await round(fleet, ['sn1', 'sn3']);
    const rows = await fleet.store.listAssignments();
    const owners = new Map();
    for (const row of rows) {
        assert.ok(!owners.has(row.shardId), `shard ${row.shardId} has exactly one row`);
        owners.set(row.shardId, row.ownerRole);
    }
    assert.equal(owners.size, 8, 'all 8 shards still have exactly one owner');
    assert.equal(new Set(rows.map(r => `${r.shardId}:${r.ownerRole}`)).size, rows.length, 'no duplicate (shard, owner) pair');

    // Both survivors try to claim everything directly: the store must refuse the
    // second claimer (the atomic ON CONFLICT + lease condition), so ownership
    // never doubles even if a plan disagrees.
    const sn1 = fleet.nodes.get('sn1');
    const sn3 = fleet.nodes.get('sn3');
    const shardId = rows.find(r => r.ownerRole === 'sn1').shardId;
    const stolen = await fleet.store.claim(shardId, {
        role: 'sn3', nodeName: 'sn3', preferredRole: 'sn1', reason: 'failover',
        staleAfterMs: 90_000,
    });
    assert.equal(stolen, null, 'a live owner\'s lease cannot be taken by a peer');
    assert.equal((await fleet.store.listAssignments()).find(r => r.shardId === shardId).ownerRole, 'sn1');

    // And neither runtime serves a shard it does not own.
    for (const node of [sn1, sn3]) {
        const owned = new Set((await fleet.store.listAssignments()).filter(r => r.ownerRole === node.role).map(r => r.shardId));
        for (const id of node.state.adopted) {
            assert.ok(owned.has(id), `${node.role} serves shard ${id} only because it owns it`);
        }
    }
});

// ── 5. Node recovery ───────────────────────────────────────────────────────

test('node recovery: a returning node waits for stability and then reclaims its preferred shards', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const preferred = (await fleet.store.listAssignments())
        .filter(r => r.ownerRole === 'sn2').map(r => r.shardId).sort((a, b) => a - b);
    assert.deepEqual(preferred, [1, 4, 7]);

    for (const step of [1, 2]) await round(fleet, ['sn1', 'sn3'], { advanceMs: 60_000 });
    const failover = await fleet.store.listAssignments();
    assert.ok(failover.every(r => r.ownerRole !== 'sn2'), 'the dead node owns nothing after failover');
    assert.ok(failover.every(r => r.preferredRole === r.preferredRole), 'preferred ownership is recorded');
    assert.deepEqual(
        failover.filter(r => preferred.includes(r.shardId)).map(r => r.preferredRole).sort(),
        ['sn2', 'sn2', 'sn2'],
        'preferred_role still points at the recovered node — a failover never rewrites it',
    );

    // sn2 comes back, but only just: its heartbeat is fresh and its stability
    // window has NOT elapsed, so it must not reclaim anything yet.
    const sn2 = fleet.nodes.get('sn2');
    sn2.state.adopted.clear();
    sn2.client.ws.shards.clear();
    await sn2.runtime.claim();
    heartbeat(fleet.store, sn2, { shardIds: [], stableSinceAgeMs: 1_000 });
    const duringRecovery = await fleet.store.listAssignments();
    assert.ok(duringRecovery.filter(r => r.ownerRole === 'sn2').length === 0,
        'a recovering node claims nothing before its stability window elapses');

    // Stable now: the temporary owners hand the preferred shards back.
    for (let step = 0; step < 4; step += 1) {
        fleet.clock.now += 30_000;
        for (const role of ['sn1', 'sn2', 'sn3']) {
            const node = fleet.nodes.get(role);
            await node.runtime.reconcile({ full: true });
            heartbeat(fleet.store, node, { stableSinceAgeMs: 10 ** 6 });
        }
    }
    const recovered = await fleet.store.listAssignments();
    const counts = ['sn1', 'sn2', 'sn3'].map(role => recovered.filter(r => r.ownerRole === role).length).sort();
    assert.deepEqual(counts, [2, 3, 3], 'the balanced 3/3/2 split is restored across all three nodes');
    assert.equal(recovered.length, 8, '8 shards throughout');
});

// ── 6. A hung adoption cannot freeze the reconcile loop ────────────────────

test('adoption timeout: a hung connect is bounded, so the loop keeps reconciling and renewing', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    sn1.state.mode = 'hang';

    for (const step of [1, 2]) {
        fleet.clock.now += 60_000;
        const result = await sn1.runtime.reconcile({ full: true });
        assert.ok(result, 'reconcile returns a result even when adoption hangs');
    }
    const logs = sn1.logs.lines.join('\n');
    assert.match(logs, /runtime=adopt_failed .*reason=connect_timeout/, 'the hang is reported as a timeout failure');
    assert.equal(sn1.runtime.serving, true, 'the node keeps serving the shards it already had');

    // The loop is not stuck: a further full tick still runs, still renews and
    // returns a fresh result — an unbounded connect would have frozen it here.
    fleet.clock.now += 60_000;
    const next = await sn1.runtime.reconcile({ full: true });
    assert.ok(next, 'reconcile keeps returning results');
    assert.ok(next.adoption, 'the tick ran the adoption step instead of freezing on the hung connect');
    assert.ok(sn1.runtime.shardIds.length >= 3, 'the hang never costs this node its own shards');
});

test('the real gateway controller bounds a connect that never resolves', async () => {
    const strategy = {
        shards: new Map(),
        async spawn(ids) {
            for (const id of ids) strategy.shards.set(id, { id, connect: () => new Promise(() => {}) });
        },
    };
    const client = { ws: { shards: new Map(), _ws: { strategy } } };
    const controller = new ShardGatewayController({ client, logger: recorder(), adoptTimeoutMs: 50 });
    const result = await controller.add(4);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'connect_timeout');
    assert.equal(strategy.shards.has(4), false, 'a failed adoption leaves no half-created shard behind');
    assert.equal(client.ws.shards.has(4), false);
});

// ── 7. Adoption unsupported → the supported restart lifecycle ──────────────

test('adoption unsupported: the node claims the dead node\'s shards and asks for a restart', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    sn1.state.mode = 'unsupported';

    const restarts = [];
    sn1.runtime.setRestartHook(async (detail) => {
        restarts.push({ ...detail, at: fleet.clock.now });
        return { accepted: true, reason: 'supervised_restart' };
    });

    for (const step of [1, 2]) {
        fleet.clock.now += 60_000;
        await sn1.runtime.reconcile({ full: true });
        heartbeat(fleet.store, sn1);
    }

    assert.ok(restarts.length > 0, 'the node asks the process to restart so the shard set is applied at login');
    assert.equal(restarts[0].reason, 'runtime_adoption_unsupported');
    assert.ok(restarts[0].shardIds.length > 0, 'the restart names the shards it must serve');
    assert.match(sn1.logs.lines.join('\n'), /cannot adopt shard\(s\) .* at runtime — requesting a restart/);

    const rows = await fleet.store.listAssignments();
    const claimedBySn1 = rows.filter(r => r.ownerRole === 'sn1').map(r => r.shardId);
    assert.ok(claimedBySn1.some(id => [1, 4, 7].includes(id)), 'it keeps ownership it will serve after the restart');

    // Cooldown: a second request inside the window is suppressed, so a broken
    // gateway can never become a restart loop.
    for (const step of [3, 4]) {
        fleet.clock.now += 60_000;
        await sn1.runtime.reconcile({ full: true });
    }
    assert.ok(restarts.length >= 1, 'at least one restart request');
    for (let i = 1; i < restarts.length; i += 1) {
        assert.ok(restarts[i].at - restarts[i - 1].at >= 60_000,
            'restart requests respect the cooldown window');
    }
});

test('adoption unsupported with no restart mechanism: ownership is handed back, never held dark', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    sn1.state.mode = 'unsupported';
    sn1.runtime.setRestartHook(async () => ({ accepted: false, reason: 'not_supervised' }));

    for (const step of [1, 2]) {
        fleet.clock.now += 60_000;
        await sn1.runtime.reconcile({ full: true });
        heartbeat(fleet.store, sn1);
    }

    const rows = await fleet.store.listAssignments();
    assert.ok(rows.filter(r => r.ownerRole === 'sn1').length <= 3,
        'an unsupervised node releases shards it cannot serve instead of holding them');
    assert.match(sn1.logs.lines.join('\n'), /released shard\(s\) .* again — this node cannot serve them \(not_supervised\)/);
});

// ── 8. Transfer accounting: a DB row is not a served shard ────────────────

test('a transfer is not "complete" until the runtime reports the shard READY', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    let claimed = null;
    for (const step of [1, 2, 3]) {
        fleet.clock.now += 60_000;
        const result = await sn1.runtime.reconcile({ full: true });
        heartbeat(fleet.store, sn1);
        if (result && result.added && result.added.length) {
            claimed = result.added[0];
            break;
        }
    }
    assert.ok(claimed != null, 'sn1 took over a shard');
    assert.ok(sn1.runtime.pendingTransfers.some(t => t.shardId === claimed), 'the transfer is pending until READY');
    assert.doesNotMatch(sn1.logs.lines.join('\n'), new RegExp(`complete: shard ${claimed}`), 'no completion before READY');

    sn1.runtime.noteGatewayEvent('ready', claimed, { guildCount: 4 });
    assert.equal(sn1.runtime.pendingTransfers.some(t => t.shardId === claimed), false, 'READY resolves the transfer');
    assert.match(sn1.logs.lines.join('\n'), new RegExp(`\\[SHARD-TRANSFER] complete: shard ${claimed} old=sn2 new=sn1`));
});

// ── 9. Steady state after a failover stays cheap ───────────────────────────

test('after a failover the survivors stop re-planning on every tick', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    for (const step of [1, 2]) {
        fleet.clock.now += 60_000;
        const result = await sn1.runtime.reconcile({ full: true });
        heartbeat(fleet.store, sn1);
        for (const shardId of (result && result.added) || []) sn1.runtime.noteGatewayEvent('ready', shardId);
    }
    assert.ok(sn1.runtime.shardIds.length > 3, 'sn1 is temporarily serving more than its preferred share');

    // With nothing left to move, the cheap tick must be allowed again: holding
    // an extra share is the expected steady state while a peer is down, and
    // re-planning every tick kept the whole fleet's query volume elevated.
    const full = await sn1.runtime.reconcile({ full: true });
    assert.ok(full);
    const cheap = await sn1.runtime.reconcile({ full: false });
    assert.equal(cheap.reason, 'renew_only', 'a stable post-failover fleet takes the cheap path');
});

// ── 10. A released shard must stop being advertised as served ──────────────

test('a node that releases everything stops advertising those shards, so a peer takes them', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    const ownShards = [...sn1.state.adopted];
    assert.deepEqual(ownShards, [0, 3, 6]);
    await sn1.runtime.reconcile({ full: true });

    // The gateway is gone: no READY session for any shard. Advance past the
    // gateway-lost timeout so the watchdog releases ownership.
    sn1.client.ws.shards.clear();
    // Time must ADVANCE between ticks: the watchdog measures how long a shard
    // has been unready, so a single fixed offset would look like no elapsed time.
    const realNow = Date.now;
    let skew = 0;
    Date.now = () => realNow() + skew;
    try {
        for (let tick = 0; tick < 3; tick += 1) {
            skew += 60_000;
            await sn1.runtime.reconcile({ full: true });
            heartbeat(fleet.store, sn1);
        }
    } finally {
        Date.now = realNow;
    }

    const rows = await fleet.store.listAssignments();
    assert.equal(rows.filter(r => r.ownerRole === 'sn1').length, 0, 'the dead gateway released its shards');
    const telemetry = sn1.runtime.telemetry(sn1.client);
    assert.deepEqual(telemetry.shardIds, [], 'a released shard is NOT advertised as served (stale telemetry blocked every takeover)');

    // …and the survivors pick them up, keeping the 8-shard split honest.
    for (let tick = 0; tick < 3; tick += 1) {
        fleet.clock.now += 60_000;
        for (const role of ['sn2', 'sn3']) {
            const node = fleet.nodes.get(role);
            await node.runtime.reconcile({ full: true });
            heartbeat(fleet.store, node);
        }
    }
    const after = await fleet.store.listAssignments();
    assert.equal(after.length, 8, 'still 8 shards');
    assert.equal(after.filter(r => r.ownerRole === 'sn1').length, 0, 'the broken node holds nothing');
    const serving = [...fleet.nodes.get('sn2').runtime.shardIds, ...fleet.nodes.get('sn3').runtime.shardIds].sort((a, b) => a - b);
    assert.deepEqual(serving, [0, 1, 2, 3, 4, 5, 6, 7], 'the two healthy nodes now serve all 8');
});

// ── 11. Owned-but-never-READY, while the rest of the node is healthy ───────

test('a single shard that never becomes READY is released instead of staying dark', async () => {
    const fleet = makeFleet();
    await round(fleet, ['sn1', 'sn2', 'sn3']);
    const sn1 = fleet.nodes.get('sn1');
    await sn1.runtime.reconcile({ full: true });
    assert.deepEqual([...sn1.state.adopted], [0, 3, 6], 'sn1 serves its three preferred shards');

    // One of them stops being READY (session dropped, discord.js never recovers
    // it) while the other two stay healthy — the "31 guilds cached, 0 online"
    // shape, at shard scale.
    const stuck = 3;
    sn1.client.ws.shards.get(stuck).status = 1;
    sn1.runtime.noteGatewayEvent('disconnect', stuck, { code: 1006 });

    const realNow = Date.now;
    let skew = 0;
    Date.now = () => realNow() + skew;
    try {
        for (let tick = 0; tick < 3; tick += 1) {
            skew += 60_000;
            await sn1.runtime.reconcile({ full: true });
            heartbeat(fleet.store, sn1);
        }
    } finally {
        Date.now = realNow;
    }

    const rows = await fleet.store.listAssignments();
    // A release leaves the row in place with an empty owner (never deleted): the
    // epoch and preferred_role must survive for the peer that claims it.
    assert.ok(!rows.find(r => r.shardId === stuck).ownerRole, 'the unready shard is handed back');
    assert.deepEqual([...sn1.state.adopted].filter(id => id !== stuck).length, 2, 'its healthy shards stay with it');
    assert.deepEqual(sn1.runtime.shardIds, [0, 6], 'the runtime keeps serving only what is READY');
    assert.match(sn1.logs.lines.join('\n'), new RegExp(`shard ${stuck} owned but not READY for \\d+s`), 'the release names the reason');

    // The peer adopts it.
    for (let tick = 0; tick < 3; tick += 1) {
        fleet.clock.now += 60_000;
        for (const role of ['sn2', 'sn3']) {
            const node = fleet.nodes.get(role);
            await node.runtime.reconcile({ full: true });
            heartbeat(fleet.store, node);
        }
    }
    const served = [...fleet.nodes.get('sn2').state.adopted, ...fleet.nodes.get('sn3').state.adopted];
    assert.ok(served.includes(stuck), 'a healthy peer now serves the abandoned shard');
});
