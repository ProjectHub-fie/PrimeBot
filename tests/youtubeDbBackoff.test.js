'use strict';

/**
 * A YouTube database that exhausted its plan quota must not spam the log or the
 * database, and must never touch shard management.
 *
 * Production logs:
 *   [YOUTUBE DB] Table init failed: Your account or project has exceeded the quota. Upgrade your plan to increase limits.
 *   [YOUTUBE] Poll loop error: Your account or project has exceeded the quota. Upgrade your plan to increase limits.
 *
 * The poll loop retried every 3 minutes on every node. It is an optional
 * feature: back off geometrically (bounded), log a change once, and recover
 * automatically when the database answers again.
 */

const test = require('node:test');
const assert = require('node:assert');

const dbPath = require.resolve('../server/youtubeDb');

/** Load a fresh youtubeManager with a stubbed lease acquisition. */
function loadManager(acquire) {
    const prev = require.cache[dbPath];
    require.cache[dbPath] = {
        id: dbPath,
        filename: dbPath,
        loaded: true,
        exports: { acquirePollLease: acquire },
    };
    const managerPath = require.resolve('../utils/youtubeManager');
    delete require.cache[managerPath];
    const mod = require('../utils/youtubeManager');
    if (prev) require.cache[dbPath] = prev;
    else delete require.cache[dbPath];
    return mod;
}

function captureConsoleErrors() {
    const original = console.error;
    const lines = [];
    console.error = (...args) => lines.push(args.join(' '));
    return { lines, restore: () => { console.error = original; } };
}

const QUOTA = new Error('Your account or project has exceeded the quota. Upgrade your plan to increase limits.');

test('a quota error backs off geometrically, logs once, and never throws', async () => {
    let calls = 0;
    const mod = loadManager(async () => { calls += 1; throw QUOTA; });
    const manager = new mod.YouTubeManager({});
    manager._stopped = false;
    const capture = captureConsoleErrors();
    try {
        await manager._loop();
        assert.equal(calls, 1);
        assert.equal(manager.status.consecutiveErrors, 1);
        assert.equal(manager.status.backoffMs, mod.POLL_INTERVAL_MS, 'first backoff is the base poll interval');
        assert.ok(manager.status.pausedUntil instanceof Date);
        assert.equal(capture.lines.length, 1, 'one clear log line, not one per poll');
        assert.match(capture.lines[0], /YouTube database unavailable/);
        assert.match(capture.lines[0], /isolated from shard management/);

        // A second identical failure grows the backoff but does not repeat the log.
        await manager._loop();
        assert.equal(manager.status.backoffMs, mod.POLL_INTERVAL_MS * 2);
        assert.equal(capture.lines.length, 1, 'identical failures stay quiet');
        assert.equal(manager.status.active, false);
    } finally {
        manager.stop();
        capture.restore();
    }
});

test('recovery clears the backoff and resumes polling', async () => {
    let fail = true;
    const mod = loadManager(async () => {
        if (fail) throw QUOTA;
        return false; // not the lease holder — a healthy, quiet cycle
    });
    const manager = new mod.YouTubeManager({});
    const capture = captureConsoleErrors();
    try {
        await manager._loop();
        assert.ok(manager.status.backoffMs > 0);
        fail = false;
        await manager._loop();
        assert.equal(manager.status.backoffMs, 0, 'a healthy cycle resets the backoff');
        assert.equal(manager.status.pausedUntil, null);
        assert.equal(manager.status.consecutiveErrors, 0);
    } finally {
        manager.stop();
        capture.restore();
    }
});

test('a non-database error is not treated as a quota pause', async () => {
    const mod = loadManager(async () => { throw new Error('unexpected feed parser bug'); });
    const manager = new mod.YouTubeManager({});
    const capture = captureConsoleErrors();
    try {
        await manager._loop();
        assert.equal(manager.status.backoffMs, 0, 'normal cadence');
        assert.match(capture.lines.join('\n'), /Poll loop error/);
    } finally {
        manager.stop();
        capture.restore();
    }
});
