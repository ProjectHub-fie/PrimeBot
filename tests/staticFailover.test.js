/**
 * Static priority failover (sn1 Primary > sn2 Secondary > sn3 Tertiary).
 *
 * The intended architecture is SINGLE-ACTIVE: exactly one node serves Discord
 * at a time, the other two hold no gateway session and take over only after the
 * holder has missed multiple heartbeats. These tests pin the failover decisions
 * (against an in-memory model of bot_failover_lock + bot_node_status), the
 * status classification (a stale lease must never make a standby look active),
 * and the wiring that keeps a failed takeover from leaving a node "Active / No
 * gateway" while the fleet is down.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

// ── drizzle SQL → { text, params } ─────────────────────────────────────────
// drizzle 0.39 stores literal text in StringChunk objects and interpolated
// values as raw chunks, so a value chunk is anything that is not a StringChunk.
function sqlInfo(query, params = []) {
    if (!query || !Array.isArray(query.queryChunks)) return { text: String(query), params };
    let text = '';
    for (const chunk of query.queryChunks) {
        if (chunk && chunk.constructor && chunk.constructor.name === 'StringChunk') {
            text += (chunk.value || []).join('');
        } else if (chunk && Array.isArray(chunk.queryChunks)) {
            const sub = sqlInfo(chunk, params);
            text += sub.text;
        } else {
            params.push(chunk);
            text += `$${params.length}`;
        }
    }
    return { text, params };
}

// ── in-memory model of bot_failover_lock + bot_node_status ─────────────────
function makeDb() {
    const db = {
        lease: null,
        nodes: new Map(),
        queries: [],
        fail: false,
        setLease(nodeName, role, ageMs = 0) {
            db.lease = { ownerNodeName: nodeName, ownerRole: role, ageMs };
        },
        setNode(role, { nodeName = role, active = true, ageMs = 0, intervalMs = 30000 } = {}) {
            db.nodes.set(role, {
                role,
                node_name: nodeName,
                active,
                age_ms: ageMs,
                heartbeat_interval_ms: intervalMs,
            });
        },
        async execute(query) {
            const { text, params } = sqlInfo(query);
            db.queries.push(text);
            if (db.fail) throw new Error('ECONNREFUSED 5432');
            const t = text.replace(/\s+/g, ' ').trim();
            if (/^(CREATE|ALTER|DROP|DO \$\$)/i.test(t)) return { rows: [], rowCount: 0 };

            if (/INSERT INTO bot_failover_lock/i.test(t)) {
                if (db.lease) return { rows: [], rowCount: 0 };
                db.lease = { ownerNodeName: params[0], ownerRole: params[1], ageMs: 0 };
                return { rows: [], rowCount: 1 };
            }
            if (/FROM bot_failover_lock/i.test(t)) {
                if (!db.lease) return { rows: [], rowCount: 0 };
                return {
                    rows: [{
                        owner_node_name: db.lease.ownerNodeName,
                        owner_role: db.lease.ownerRole,
                        age_ms: db.lease.ageMs,
                    }],
                    rowCount: 1,
                };
            }
            if (/UPDATE bot_failover_lock/i.test(t)) {
                // Scoped reuse/refresh: WHERE id = 1 AND owner_node_name = $1 AND owner_role = $2
                if (/WHERE id = 1 AND owner_node_name/i.test(t)) {
                    const [nodeName, role] = params;
                    if (!db.lease || db.lease.ownerNodeName !== nodeName || db.lease.ownerRole !== role) {
                        return { rows: [], rowCount: 0 };
                    }
                    db.lease.ageMs = 0;
                    return { rows: [], rowCount: 1 };
                }
                // Unconditional steal.
                db.lease = { ownerNodeName: params[0], ownerRole: params[1], ageMs: 0 };
                return { rows: [], rowCount: 1 };
            }
            if (/DELETE FROM bot_failover_lock/i.test(t)) {
                const [nodeName, role] = params;
                if (db.lease && db.lease.ownerNodeName === nodeName && db.lease.ownerRole === role) db.lease = null;
                return { rows: [], rowCount: 1 };
            }
            if (/FROM bot_node_status/i.test(t)) {
                if (/WHERE active = true/i.test(t)) {
                    const rows = [...db.nodes.values()].filter(n => n.active).map(n => ({ ...n }));
                    return { rows, rowCount: rows.length };
                }
                if (/WHERE role =/i.test(t)) {
                    const node = db.nodes.get(params[0]);
                    return { rows: node ? [{ ...node }] : [], rowCount: node ? 1 : 0 };
                }
                return { rows: [], rowCount: 0 };
            }
            if (/INSERT INTO bot_node_status|UPDATE bot_node_status/i.test(t)) {
                return { rows: [], rowCount: 1 };
            }
            return { rows: [], rowCount: 0 };
        },
    };
    return db;
}

function loadNodeFailover(db) {
    const seasonPath = require.resolve('../server/seasonDb');
    require.cache[seasonPath] = {
        id: seasonPath,
        filename: seasonPath,
        loaded: true,
        exports: { seasonDb: { execute: (q) => db.execute(q) } },
    };
    const modulePath = require.resolve('../utils/nodeFailover');
    delete require.cache[modulePath];
    return require('../utils/nodeFailover');
}

// ── 1. all nodes online: sn1 serves, sn2/sn3 stand by ─────────────────────
test('with all three nodes online only sn1 acquires the lease', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);

    const sn1 = await nf.acquireLease('sn1', 'NR0008');
    db.setNode('sn1', { nodeName: 'NR0008', active: true, ageMs: 2000 });
    const sn2 = await nf.acquireLease('sn2', 'NUKN44');
    const sn3 = await nf.acquireLease('sn3', 'NUKN3');

    assert.equal(sn1.acquired, true);
    assert.equal(sn2.acquired, false);
    assert.equal(sn3.acquired, false);
    assert.equal(db.lease.ownerRole, 'sn1');
});

// ── 2. sn1 offline: sn2 takes over ────────────────────────────────────────
test('when sn1 stops heartbeating sn2 takes the lease', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NR0008', 'sn1', 200000);
    db.setNode('sn1', { nodeName: 'NR0008', active: true, ageMs: 200000 });

    const res = await nf.acquireLease('sn2', 'NUKN44');
    assert.equal(res.acquired, true);
    assert.equal(res.stolen, true);
    assert.deepEqual(res.previousOwner, { nodeName: 'NR0008', role: 'sn1' });
    assert.equal(db.lease.ownerRole, 'sn2');
});

// ── 3. sn1 and sn2 offline: sn3 takes over ────────────────────────────────
test('when both higher-priority nodes are dead sn3 takes the lease', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NUKN44', 'sn2', 200000);
    db.setNode('sn1', { nodeName: 'NR0008', active: true, ageMs: 200000 });
    db.setNode('sn2', { nodeName: 'NUKN44', active: true, ageMs: 200000 });

    const res = await nf.acquireLease('sn3', 'NUKN3');
    assert.equal(res.acquired, true);
    assert.equal(res.stolen, true);
    assert.equal(db.lease.ownerRole, 'sn3');
});

// ── 4. sn1 recovers: it reclaims from sn2 ─────────────────────────────────
test('a recovered sn1 reclaims the lease from a healthy sn2', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NUKN44', 'sn2', 3000);
    db.setNode('sn2', { nodeName: 'NUKN44', active: true, ageMs: 3000 });

    const res = await nf.acquireLease('sn1', 'NR0008');
    assert.equal(res.acquired, true);
    assert.equal(res.stolen, true);
    assert.equal(res.wasCovering, true);
    assert.deepEqual(res.previousOwner, { nodeName: 'NUKN44', role: 'sn2' });
    assert.equal(db.lease.ownerRole, 'sn1');
});

// ── 5. sn2 recovers while sn3 serves: sn2 reclaims ────────────────────────
test('a recovered sn2 reclaims from sn3', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NUKN3', 'sn3', 3000);
    db.setNode('sn3', { nodeName: 'NUKN3', active: true, ageMs: 3000 });

    const res = await nf.acquireLease('sn2', 'NUKN44');
    assert.equal(res.acquired, true);
    assert.equal(res.stolen, true);
    assert.equal(db.lease.ownerRole, 'sn2');
});

// ── 6. a standby never opens a gateway session ────────────────────────────
test('connectBot acquires the lease BEFORE logging in and returns when it loses', () => {
    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    const start = src.indexOf('async function connectBot');
    const body = src.slice(start, src.indexOf('function startStandbyMonitor'));
    const acquire = body.indexOf('const lease = await nodeFailover.acquireLease');
    const bail = body.indexOf('Could not acquire lease before connecting');
    const login = body.indexOf('await withTimeout(client.login(resolvedToken)');
    assert.ok(acquire > 0 && bail > acquire && login > bail,
        'the lease check (and its early return) must precede client.login()');
});

// ── 7. concurrent claims: exactly one node wins ───────────────────────────
test('two standbys racing for an empty lease produce exactly one winner', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);

    const [sn2, sn3] = await Promise.all([
        nf.acquireLease('sn2', 'NUKN44'),
        nf.acquireLease('sn3', 'NUKN3'),
    ]);
    const winners = [sn2, sn3].filter(r => r.acquired);
    assert.equal(winners.length, 1, 'the atomic INSERT must let only one node claim the lease');
    assert.ok(['sn2', 'sn3'].includes(db.lease.ownerRole));
});

// ── 8. one missed heartbeat must NOT trigger a takeover ───────────────────
test('a single missed heartbeat does not make the holder look dead', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NR0008', 'sn1', 60000);          // lease stale (60s)
    db.setNode('sn1', { nodeName: 'NR0008', active: true, ageMs: 60000, intervalMs: 30000 });

    assert.equal(nf.FAILOVER_HEARTBEAT_MISSES, 2);
    assert.equal(nf.isHeartbeatFreshForTakeover(60000, 30000), true, '60s is one missed beat of a 30s cadence');
    const other = await nf.getOtherActiveNode('NUKN44', 'sn2');
    assert.ok(other, 'sn1 must still be considered active after one missed beat');
    assert.equal((await nf.acquireLease('sn2', 'NUKN44')).acquired, false);
});

test('two missed heartbeats allow the secondary to take over', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NR0008', 'sn1', 90000);
    db.setNode('sn1', { nodeName: 'NR0008', active: true, ageMs: 90000, intervalMs: 30000 });

    assert.equal(nf.isHeartbeatFreshForTakeover(90000, 30000), false);
    assert.equal(await nf.getOtherActiveNode('NUKN44', 'sn2'), null);
    assert.equal((await nf.acquireLease('sn2', 'NUKN44')).acquired, true);
});

// ── 9. database outage: fail safe, never split-brain ──────────────────────
test('an unreachable lease database fails safe (no node activates)', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.fail = true;

    const res = await nf.acquireLease('sn1', 'NR0008');
    assert.equal(res.acquired, false);
    assert.equal(res.ownerNodeName, null);
});

test('the boot path stands by instead of connecting when the lease check throws', () => {
    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    const start = src.indexOf('async function startWithFailoverCheck');
    const end = src.indexOf('async function gracefulShutdown');
    const body = src.slice(start, end);
    const catchIdx = body.indexOf('Startup lease check failed');
    const standby = body.indexOf('startStandbyMonitor();', catchIdx);
    const connect = body.indexOf('await connectBot(true);', catchIdx);
    assert.ok(catchIdx > 0, 'the catch block exists');
    assert.ok(standby > catchIdx, 'a DB error returns to standby');
    assert.ok(body.slice(standby, connect).includes('return;'), 'the catch returns before connecting');
    assert.ok(connect > standby, 'the normal path still connects after a successful check');
});

// ── 10. static shard assignment is preserved (no redistribution) ──────────
test('static mode serves the full shard set from the active node and never claims shards', () => {
    const { resolveShardConfig } = require('../utils/sharding/config');
    const cfg = resolveShardConfig({ SHARD_COUNT: '3', SHARD_NODES: 'sn1,sn2,sn3', SHARD_MODE: 'static' }, { role: 'sn1' });
    assert.equal(cfg.isStatic, true);
    assert.equal(cfg.shardCount, 3);

    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    assert.match(src, /const SHARDING_ENABLED = shardRuntime\.enabled && !shardRuntime\.config\.isStatic;/,
        'static mode must never enter the active-active claim path');
    assert.match(src, /function applyStaticShardCount\(/);
    assert.match(src, /target\.options\.shards = Array\.from\(\{ length: STATIC_SHARD_COUNT \}/,
        'the active node opens every shard');
});

// ── 11. the dynamic coordinator is never used in static mode ──────────────
test('static mode creates no coordinator and starts no renew loop', async () => {
    const { createShardRuntime } = require('../utils/sharding/runtime');
    const rt = createShardRuntime({
        env: { SHARD_COUNT: '3', SHARD_NODES: 'sn1,sn2,sn3', SHARD_MODE: 'static' },
        store: { claim: async () => { throw new Error('must not be called'); } },
        logger: { log() {}, warn() {}, error() {} },
    });
    assert.equal(rt.config.isStatic, true);
    assert.equal(rt.coordinator, null);
    assert.equal(rt.startLoop(), null);
});

// ── 12. a stale node cannot renew or release a lease it does not own ──────
test('only the lease owner can refresh or release it', async () => {
    const db = makeDb();
    const nf = loadNodeFailover(db);
    db.setLease('NUKN3', 'sn3', 5000);

    assert.equal(await nf.refreshLease('NUKN44', 'sn2'), false, 'a non-owner cannot renew');
    await nf.releaseLease('NUKN44', 'sn2');
    assert.equal(db.lease.ownerRole, 'sn3', 'a non-owner cannot delete the lease');
    assert.equal(await nf.refreshLease('NUKN3', 'sn3'), true, 'the owner can renew');
});

// ── status: a stale lease must never label a standby Active/Degraded ──────
test('a stale lease does not make a healthy standby look active or degraded', () => {
    const { evaluateState } = require('../utils/statusWorker');
    const pulse = (role, extra) => ({
        role,
        nodeId: role,
        nodeName: role,
        ageMs: 20000,
        processHealth: 'healthy',
        gatewayConnected: false,
        gatewayReady: false,
        shardsTotal: 0,
        shardsReady: 0,
        shardsActive: 0,
        resource: { heartbeatIntervalMs: 30000 },
        ...extra,
    });
    const pulses = [
        pulse('sn1', { gatewayConnected: true, gatewayReady: true, shardsTotal: 1, shardsReady: 1, shardsActive: 1 }),
        pulse('sn2', { processHealth: 'running' }),
        pulse('sn3', { processHealth: 'running' }),
    ];
    // The holder stopped renewing 16 hours ago (a node that took the lease and
    // never opened a gateway). It must not be reported as the active node.
    const state = evaluateState(pulses, { activeNodeId: 'sn2', activeRole: 'sn2', ageMs: 16 * 3600 * 1000 });

    assert.equal(state.nodes.sn1.isActive, true);
    assert.equal(state.nodes.sn2.isActive, false);
    assert.equal(state.nodes.sn2.online, true);
    assert.equal(state.nodes.sn2.healthy, true);
    assert.equal(state.nodes.sn2.statusReason, 'standby');
    assert.equal(state.nodes.sn2.tier, 'Secondary');
    assert.equal(state.nodes.sn2.eligible, true);
    assert.equal(state.nodes.sn3.tier, 'Tertiary');
    assert.equal(state.gateway.status, 'operational');
    assert.equal(state.bot.status, 'operational');
});

// ── shard reporting: discord.js v14 stores shards on client.ws ────────────
test('the pulse reads shards from client.ws.shards, not client.shards', () => {
    const { buildPulse } = require('../utils/monitorPulse');
    const shards = new Map([[0, { id: 0, status: 0 }], [1, { id: 1, status: 0 }]]);
    const pulse = buildPulse({ ws: { status: 0, shards }, user: { id: '1' } });
    assert.equal(pulse.gatewayReady, true);
    assert.equal(pulse.shardsTotal, 2);
    assert.deepEqual(pulse.shardIds, [0, 1]);

    // Legacy clients that still expose client.shards keep working.
    const legacy = buildPulse({ shards, user: { id: '1' } });
    assert.equal(legacy.shardsTotal, 2);
});

// ── single-active telemetry: the serving node reports its shards ──────────
test('the active node publishes shard telemetry even without SHARD_COUNT', () => {
    const { createShardRuntime } = require('../utils/sharding/runtime');
    const logger = { log() {}, warn() {}, error() {} };

    const active = createShardRuntime({
        env: {},
        logger,
        client: { options: {}, ws: { shards: new Map([[0, { id: 0, status: 0 }]]) } },
    });
    assert.equal(active.enabled, false, 'no SHARD_COUNT means the coordinator is inert');
    const activeTelemetry = active.telemetry();
    assert.ok(activeTelemetry, 'a serving node still reports its shards');
    assert.deepEqual(activeTelemetry.shardIds, [0]);
    assert.equal(activeTelemetry.shardReady, 1);

    const standby = createShardRuntime({ env: {}, logger, client: { options: {}, ws: { shards: new Map() } } });
    assert.equal(standby.telemetry(), null, 'a standby owns no shards');
});

// ── a failed handshake must be recoverable ────────────────────────────────
test('a failed login installs a fresh WebSocketManager and releases the lease', () => {
    const src = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    assert.match(src, /function resetWebSocketManager\(/);
    assert.match(src, /client\.ws = new WebSocketManager\(client\)/);
    const start = src.indexOf('async function connectBot');
    const end = src.indexOf('function startStandbyMonitor');
    const body = src.slice(start, end);
    assert.match(body, /resetWebSocketManager\(\)/);
    assert.match(body, /withTimeout\(client\.destroy\(\)/, 'a timed-out login is torn down (no dual-active)');
    assert.match(body, /await nodeFailover\.releaseLease\(nodeFailover\.NODE_NAME, nodeFailover\.NODE_ROLE\)/,
        'a failed connection must release the active lease');
    assert.match(body, /startActiveGatewayWatchdog\(\)/);
    assert.match(body, /withTimeout\(client\.login\(resolvedToken\)/);
});
