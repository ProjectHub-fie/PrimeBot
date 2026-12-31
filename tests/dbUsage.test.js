// In-memory DB usage diagnostics: query fingerprints and pool saturation.
//
// The production report only had totals (queries/slow/avg/max), which cannot
// name the query that is slow or show whether the latency is a pool wait. These
// tests pin the bounded per-query fingerprint and the pool gauges; no database
// and no metric writes are involved.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const dbUsage = require('../utils/dbUsage');
const { poolOptions } = require('../server/poolConfig');

function fakePool({ total = 3, idle = 1, waiting = 2, delayMs = 0 } = {}) {
    return {
        totalCount: total,
        idleCount: idle,
        waitingCount: waiting,
        async query() {
            if (delayMs) await new Promise(resolve => setTimeout(resolve, delayMs));
            return { rows: [] };
        },
        async connect() { return { query: async () => ({ rows: [] }) }; },
    };
}

test('query fingerprints remove literals but keep bind parameters', () => {
    assert.equal(
        dbUsage.normalizeQuery("SELECT * FROM t WHERE id = 42 AND name = 'bob'"),
        'SELECT * FROM t WHERE id = ? AND name = ?',
    );
    assert.equal(
        dbUsage.normalizeQuery('SELECT * FROM t WHERE id = $1 AND name = $2'),
        'SELECT * FROM t WHERE id = $1 AND name = $2',
    );
    assert.equal(dbUsage.normalizeQuery('   '), '');
});

test('the snapshot reports the most frequent and slowest query shapes', async () => {
    dbUsage.reset();
    const pool = dbUsage.instrumentPool(fakePool({ delayMs: 120 }), 'test-pool');
    await pool.query("SELECT * FROM live_polls WHERE id = 1 AND question = 'a'");
    await pool.query('SELECT * FROM live_polls WHERE id = 2');
    const snapshot = dbUsage.snapshot();
    assert.equal(snapshot.queries, 2);
    assert.equal(snapshot.slow, 2, 'both queries exceed the default 100ms threshold');
    assert.equal(snapshot.topQueries.byCount[0].query.startsWith('SELECT * FROM live_polls'), true);
    assert.equal(snapshot.topQueries.bySlow[0].slow, 1);
    assert.equal(snapshot.pools[0].label, 'test-pool');
    assert.equal(snapshot.pools[0].waiting, 2);
    assert.match(dbUsage.formatReport(), /Pool wait:  test-pool=2/);
    assert.match(dbUsage.formatReport(), /Slow SQL:/);
});

test('reset clears query and pool diagnostics', async () => {
    dbUsage.reset();
    const pool = dbUsage.instrumentPool(fakePool(), 'reset-pool');
    await pool.query('SELECT 1');
    assert.equal(dbUsage.snapshot().queries, 1);
    dbUsage.reset();
    const empty = dbUsage.snapshot();
    assert.equal(empty.queries, 0);
    assert.equal(empty.topQueries.byCount.length, 0);
    assert.equal(empty.pools.length, 0);
});


test('pool options cap a runaway query on both sides of the socket', () => {
    const previous = process.env.DB_STATEMENT_TIMEOUT_MS;
    const previousQuery = process.env.DB_QUERY_TIMEOUT_MS;
    delete process.env.DB_STATEMENT_TIMEOUT_MS;
    delete process.env.DB_QUERY_TIMEOUT_MS;
    try {
        const options = poolOptions();
        assert.ok(options.statement_timeout > 0, 'the server cancels a runaway statement');
        // The client cap must be LONGER: it also covers a suspended Neon
        // endpoint resuming, which the server-side timer cannot see. Equal
        // timeouts cancelled the first query after every idle window.
        assert.ok(options.query_timeout > 0);
        assert.ok(options.query_timeout > options.statement_timeout);
    } finally {
        if (previous === undefined) delete process.env.DB_STATEMENT_TIMEOUT_MS;
        else process.env.DB_STATEMENT_TIMEOUT_MS = previous;
        if (previousQuery === undefined) delete process.env.DB_QUERY_TIMEOUT_MS;
        else process.env.DB_QUERY_TIMEOUT_MS = previousQuery;
    }
});
