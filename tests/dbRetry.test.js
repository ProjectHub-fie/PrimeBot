'use strict';

/**
 * Transient database failures (the reconciler's "Query read timeout").
 *
 * Neon autosuspends an idle compute endpoint. The first query after the idle
 * window resumes it, and that resume can exceed the client-side query timeout —
 * which is exactly the error that aborted a reconcile while the pool reported
 * one idle connection. It is retryable; the registry was never down.
 */

const test = require('node:test');
const assert = require('node:assert');

const { withDbRetry, isTransientDbError, isTimeoutError } = require('../utils/dbRetry');
const dbUsage = require('../utils/dbUsage');
const poolConfig = require('../server/poolConfig');

const SILENT = { warn() {}, log() {}, error() {} };

test('classifies cold-start timeouts and connection errors as transient', () => {
    assert.equal(isTransientDbError(new Error('Query read timeout')), true);
    assert.equal(isTransientDbError(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })), true);
    assert.equal(isTransientDbError(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), true);
    assert.equal(isTransientDbError(Object.assign(new Error('cannot connect now'), { code: '57P03' })), true);
    assert.equal(isTransientDbError(Object.assign(new Error('syntax error'), { code: '42601' })), false);
    assert.equal(isTransientDbError(new Error('duplicate key')), false);
    assert.equal(isTransientDbError(null), false);

    assert.equal(isTimeoutError(new Error('Query read timeout')), true);
    assert.equal(isTimeoutError(new Error('duplicate key')), false);
});

test('a query timeout is retried once and then succeeds', async () => {
    let calls = 0;
    const result = await withDbRetry(async () => {
        calls += 1;
        if (calls === 1) throw new Error('Query read timeout');
        return 'ok';
    }, { label: 'test read', baseDelayMs: 1, logger: SILENT });
    assert.equal(result, 'ok');
    assert.equal(calls, 2);
});

test('retries are bounded and a permanent error is not retried', async () => {
    let transientCalls = 0;
    await assert.rejects(
        withDbRetry(async () => {
            transientCalls += 1;
            throw new Error('Query read timeout');
        }, { label: 'test read', retries: 2, baseDelayMs: 1, logger: SILENT }),
        /Query read timeout/,
    );
    assert.equal(transientCalls, 3, 'initial attempt + 2 retries, never unbounded');

    let permanentCalls = 0;
    await assert.rejects(
        withDbRetry(async () => {
            permanentCalls += 1;
            throw Object.assign(new Error('relation does not exist'), { code: '42P01' });
        }, { label: 'test read', retries: 2, baseDelayMs: 1, logger: SILENT }),
    );
    assert.equal(permanentCalls, 1, 'a broken query is not hammered');
});

test('timeouts are counted separately from failures so the dashboard can show them', async () => {
    dbUsage.reset();
    await withDbRetry(async () => { throw new Error('Query read timeout'); },
        { label: 'shard store listAssignments', retries: 0, logger: SILENT }).catch(() => {});
    const snapshot = dbUsage.snapshot();
    assert.equal(snapshot.timeouts, 1);
    assert.match(snapshot.lastTimeoutMessage, /Query read timeout/);
    assert.ok(Array.isArray(snapshot.byPool));
    const pool = snapshot.byPool.find(p => p.label === 'shard store listAssignments');
    assert.ok(pool && pool.timeouts === 1, 'the timeout is attributed to its pool label');
});

test('the client query timeout can outlast a Neon cold start, separately from statement_timeout', () => {
    const opts = poolConfig.poolOptions({ max: 2 });
    assert.ok(opts.query_timeout >= 30000, 'client cap covers a suspended endpoint resuming');
    assert.ok(opts.query_timeout > opts.statement_timeout,
        'the runaway-statement guard stays shorter than the cold-start allowance');
    assert.ok(opts.connectionTimeoutMillis >= 20000);
});
