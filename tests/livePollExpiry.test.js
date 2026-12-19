// Expired live-poll sweep.
//
// The production failure was a schema error before this logic could run, so
// this test pins the sweep itself: an expired active poll is marked inactive,
// the cache is updated, and no update is issued when nothing is due.
//
// The real Drizzle table/expression objects are used; only the pool and the
// drizzle instance are replaced, so the query shape and column references are
// the production ones.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

function fakeDb(expired) {
    const calls = { updates: 0 };
    return {
        calls,
        select() {
            return {
                from() {
                    return {
                        where() { return Promise.resolve(expired); },
                    };
                },
            };
        },
        update() {
            return {
                set() {
                    return {
                        where() { calls.updates++; return Promise.resolve(); },
                    };
                },
            };
        },
    };
}

function loadManagerWith(db) {
    process.env.LIVE_DATABASE_URL = process.env.LIVE_DATABASE_URL || 'postgres://fake/fake';

    const liveDbPath = require.resolve(path.join(ROOT, 'server', 'liveDb.js'));
    require.cache[liveDbPath] = {
        id: liveDbPath,
        filename: liveDbPath,
        loaded: true,
        exports: {
            livePool: {
                connect: async () => ({ query: async () => ({}), release() {} }),
                query: async () => ({}),
            },
        },
    };

    const pgOrmPath = require.resolve('drizzle-orm/node-postgres');
    require.cache[pgOrmPath] = {
        id: pgOrmPath,
        filename: pgOrmPath,
        loaded: true,
        exports: { drizzle: () => db },
    };

    const managerPath = require.resolve(path.join(ROOT, 'utils', 'livePollManager.js'));
    delete require.cache[managerPath];
    const LivePollManager = require(managerPath);
    return LivePollManager;
}

test('an expired active poll is closed and its cache entry is updated', async () => {
    const db = fakeDb([{ pollId: 'p1', question: 'Q', messageId: null, channelId: null }]);
    const LivePollManager = loadManagerWith(db);
    const manager = new LivePollManager(null);
    await manager.waitForReady();
    manager.pollCaches.set('p1', { pollId: 'p1', question: 'Q', isActive: true });
    manager.getPollResults = async () => ({ poll: { pollId: 'p1' }, options: [], totalVotes: 0 });

    await manager.checkExpiredPolls();
    assert.equal(db.calls.updates, 1);
    assert.equal(manager.pollCaches.get('p1').isActive, false);
});

test('no update is issued when no poll is expired', async () => {
    const db = fakeDb([]);
    const LivePollManager = loadManagerWith(db);
    const manager = new LivePollManager(null);
    await manager.waitForReady();
    manager.pollCaches.set('p1', { pollId: 'p1', question: 'Q', isActive: true });

    await manager.checkExpiredPolls();
    assert.equal(db.calls.updates, 0);
    assert.equal(manager.pollCaches.get('p1').isActive, true);
});
