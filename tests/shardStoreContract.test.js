/**
 * Shard-store contract.
 *
 * Production logged `[SHARD] Shard store UNAVAILABLE: shardStore.ensureTables is
 * not a function` while the registry was healthy: `ensureTables` existed only as
 * a module export, never as a method on the store the runtime probes. These
 * tests pin the contract from both ends — the stores must expose the method, and
 * the probe must degrade with a readable reason instead of throwing when a store
 * offers a different surface.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// The shared SEASON pool is stubbed at the module boundary, before the store
// loads, so the real PostgresShardStore class runs without a live database.
const seasonPath = require.resolve('../server/seasonDb');
const executed = [];
const fakePool = {
    async query(sql, params) {
        executed.push({ sql: String(sql), params });
        return { rows: [], rowCount: 0 };
    },
};
require.cache[seasonPath] = {
    id: seasonPath,
    filename: seasonPath,
    loaded: true,
    children: [],
    paths: [],
    exports: {
        seasonPool: fakePool,
        seasonPoolDiagnostics: () => ({ configured: true, endpoint: { host: 'localhost', port: 5432 } }),
    },
};

const { PostgresShardStore } = require('../utils/sharding/store');
const { MemoryShardStore } = require('../utils/sharding/coordinator');
const { createShardRuntime } = require('../utils/sharding/runtime');

const STORE_SRC = fs.readFileSync(path.join(__dirname, '../utils/sharding/store.js'), 'utf8');
const INDEX_SRC = fs.readFileSync(path.join(__dirname, '../index.js'), 'utf8');

const FLEET_ENV = Object.freeze({
    SHARD_COUNT: '8',
    SHARD_NODES: 'sn1,sn2,sn3',
    NODE_ROLE: 'sn1',
    NODE_NAME: 'sn1',
});

const SILENT = { log() {}, warn() {}, error() {} };

function runtimeWith(store) {
    return createShardRuntime({ env: FLEET_ENV, logger: SILENT, store });
}

function ddlSource() {
    return STORE_SRC.slice(STORE_SRC.indexOf('const DDL ='), STORE_SRC.indexOf('let ready'));
}

// ── the exported surface ────────────────────────────────────────────────────

test('PostgresShardStore exposes the ensureTables() the runtime probes for', async () => {
    const store = new PostgresShardStore();
    assert.equal(typeof store.ensureTables, 'function');

    await store.ensureTables();
    const sql = executed.map(entry => entry.sql);
    assert.ok(
        sql.some(statement => /CREATE TABLE IF NOT EXISTS bot_shard_assignment/.test(statement)),
        'the schema hook must create the ownership table',
    );
    assert.ok(
        sql.some(statement => /CREATE TABLE IF NOT EXISTS bot_shard_events/.test(statement)),
        'the schema hook must create the event table',
    );

    const before = executed.length;
    await store.ensureTables();
    assert.equal(executed.length, before, 'the DDL is memoised, not re-run per call');
});

test('the store exposes every method the runtime and coordinator call', () => {
    const postgres = new PostgresShardStore();
    for (const name of [
        'ensureTables', 'listNodes', 'listAssignments', 'claim',
        'renew', 'release', 'requestHandover', 'recordEvent', 'listEvents',
    ]) {
        assert.equal(typeof postgres[name], 'function', `PostgresShardStore.${name} is missing`);
    }

    const memory = new MemoryShardStore();
    for (const name of ['ensureTables', 'listNodes', 'listAssignments', 'claim', 'renew', 'release']) {
        assert.equal(typeof memory[name], 'function', `MemoryShardStore.${name} is missing`);
    }
});

// ── the boot probe ─────────────────────────────────────────────────────────

test('checkStore() reports the registry ready instead of "is not a function"', async () => {
    const check = await runtimeWith(new PostgresShardStore()).checkStore();
    assert.equal(check.ok, true, `expected ok, got ${JSON.stringify(check)}`);
    assert.doesNotMatch(String(check.error || ''), /is not a function/);
});

test('checkStore() accepts a store that only offers a read', async () => {
    const reads = [];
    const store = { listNodes: async () => { reads.push('listNodes'); return []; } };
    const check = await runtimeWith(store).checkStore();
    assert.equal(check.ok, true);
    assert.deepEqual(reads, ['listNodes'], 'the read is the liveness probe when there is no schema hook');
});

test('checkStore() names a missing probe instead of throwing', async () => {
    const check = await runtimeWith({}).checkStore();
    assert.equal(check.ok, false);
    assert.equal(check.reason, 'store_has_no_probe');
    assert.match(check.error, /neither ensureTables\(\) nor listNodes\(\)/);
    assert.doesNotMatch(check.error, /is not a function/);
});

test('checkStore() surfaces the database error unchanged', async () => {
    const store = { ensureTables: async () => { throw new Error('ECONNREFUSED 5432'); } };
    const check = await runtimeWith(store).checkStore();
    assert.equal(check.ok, false);
    assert.match(check.error, /ECONNREFUSED 5432/);
});

test('the boot message does not promise fail-open while it is switched off', () => {
    assert.match(INDEX_SRC, /SHARD_FAIL_OPEN/);
    assert.doesNotMatch(
        INDEX_SRC,
        /the primary node will serve every shard so the bot stays online/,
        'fail-open is opt-in since the active-active fix; the log must not claim it',
    );
});

// ── one registry for the whole fleet ───────────────────────────────────────

test('every node reads the same ownership registry', async () => {
    const sn1 = new PostgresShardStore();
    const sn2 = new PostgresShardStore();
    const before = executed.length;
    await sn1.listNodes();
    await sn2.listNodes();

    const recent = executed.slice(before);
    assert.equal(recent.length, 2, 'both nodes query the shared pool');
    for (const entry of recent) assert.match(entry.sql, /FROM bot_node_status/);

    const tables = [...ddlSource().matchAll(/CREATE TABLE IF NOT EXISTS (\w+)/g)].map(match => match[1]);
    assert.deepEqual(
        [...new Set(tables)].sort(),
        ['bot_shard_assignment', 'bot_shard_events'],
        'ownership lives in one shared table set, never a per-node table',
    );
});

test('the schema bootstrap never resets ownership data', () => {
    const ddl = ddlSource();
    assert.doesNotMatch(ddl, /\bDROP\b/i);
    assert.doesNotMatch(ddl, /\bTRUNCATE\b/i);
    assert.doesNotMatch(ddl, /\bDELETE\b/i);
    assert.match(ddl, /ADD COLUMN IF NOT EXISTS preferred_role/);
    assert.match(ddl, /SET preferred_role = owner_role WHERE preferred_role IS NULL/);
});

// ── ownership safety ───────────────────────────────────────────────────────

test('a peer cannot take a shard while the owner still holds a valid lease', async () => {
    let clock = 1_000_000;
    const store = new MemoryShardStore({ now: () => clock });
    const LEASE = 15_000;

    const first = await store.claim(3, { role: 'sn1', nodeName: 'sn1', preferredRole: 'sn1', staleAfterMs: LEASE });
    assert.equal(first.ok, true);
    assert.equal(first.epoch, 1);

    clock += 5_000;
    assert.equal(
        await store.claim(3, { role: 'sn2', nodeName: 'sn2', staleAfterMs: LEASE }),
        null,
        'sn2 must not steal a shard sn1 is still renewing',
    );

    clock += 6_000;
    await store.renew([3], { role: 'sn1' });
    clock += 5_000;
    assert.equal(
        await store.claim(3, { role: 'sn2', nodeName: 'sn2', staleAfterMs: LEASE }),
        null,
        'a renewed lease restarts the reclaim countdown',
    );

    clock += LEASE + 1;
    const takeover = await store.claim(3, { role: 'sn2', nodeName: 'sn2', staleAfterMs: LEASE });
    assert.equal(takeover.ok, true);
    assert.equal(takeover.epoch, 2, 'a change of owner bumps the fencing epoch');

    const [row] = await store.listAssignments();
    assert.equal(row.ownerRole, 'sn2');
    assert.equal(row.preferredRole, 'sn1', 'failover never overwrites the preferred owner');
});

test('reclaiming your own shard keeps the fencing epoch stable', async () => {
    let clock = 0;
    const store = new MemoryShardStore({ now: () => clock });

    const first = await store.claim(1, { role: 'sn1', nodeName: 'sn1', staleAfterMs: 10_000 });
    clock += 20_000;
    const again = await store.claim(1, { role: 'sn1', nodeName: 'sn1', staleAfterMs: 10_000 });
    assert.equal(again.epoch, first.epoch, 'only an owner change may fence a running shard');
});

test('the Postgres claim keeps its lease guard and epoch fencing', () => {
    const claim = STORE_SRC.slice(STORE_SRC.indexOf('async claim('), STORE_SRC.indexOf('async renew('));
    assert.match(claim, /ON CONFLICT \(shard_id\) DO UPDATE/);
    assert.match(claim, /renewed_at < NOW\(\) - \(\$6::int \* INTERVAL '1 millisecond'\)/);
    assert.match(claim, /epoch = CASE WHEN bot_shard_assignment\.owner_role = EXCLUDED\.owner_role/);
});
