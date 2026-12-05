// Giveaway upgrade regression tests: animated application emojis, entry
// tracking, database persistence and exactly-once completion.
//
// Postgres is not available in CI, so the manager is driven with a small
// in-memory drizzle-compatible fake and a stubbed `communityPool.query`
// (justified mock — same pattern as tests/giveawayWinnerFix.test.js).

const { test } = require('node:test');
const assert = require('node:assert/strict');

const giveawayEmoji = require('../utils/giveawayEmoji');
const { communityPool } = require('../server/communityDb');
const GiveawayManager = require('../utils/giveawayManager');
const LiveGiveawayManager = require('../utils/liveGiveawayManager');
const { livePool } = require('../server/liveDb');

// ── Emoji helpers ───────────────────────────────────────────────────────────

function emojiCollection(entries) {
    const map = new Map();
    for (const [id, name, animated] of entries) map.set(id, { id, name, animated });
    return map;
}

function emojiClient(entries) {
    const collection = emojiCollection(entries);
    return {
        application: {
            emojis: {
                cache: collection,
                fetch: async () => collection,
            },
        },
    };
}

const GIFT = { id: '222222222222222222', name: 'gift', animated: true };
const ENTRY = { id: '111111111111111111', name: 'giveaway', animated: true };

// ── Drizzle-compatible fake ─────────────────────────────────────────────────

function flattenCond(cond) {
    if (cond == null) return '';
    if (typeof cond === 'string') return cond;
    if (typeof cond !== 'object') return String(cond);
    if ('column' in cond && 'value' in cond) return `${cond.column} = ${JSON.stringify(cond.value)}`;
    if (Array.isArray(cond.queryChunks)) return cond.queryChunks.map(flattenCond).join('');
    if (cond.value !== undefined) {
        if (Array.isArray(cond.value)) return cond.value.map(flattenCond).join('');
        if (typeof cond.value === 'object') return flattenCond(cond.value);
        return String(cond.value);
    }
    return '';
}

function condMatches(cond, row) {
    const sql = flattenCond(cond);
    const re = /(\w+)\s*=\s*(true|false|\d+|'([^']*)')/g;
    const conds = [];
    let m;
    while ((m = re.exec(sql)) !== null) {
        const raw = m[2];
        const want = raw === 'true' ? true : raw === 'false' ? false : /^\d+$/.test(raw) ? Number(raw) : raw;
        conds.push([m[1], want]);
    }
    if (!conds.length) return true;
    return conds.every(([col, want]) => row[col] === want);
}

function makeSchema() {
    const table = (name) => ({
        __name: name,
        messageId: 'messageId',
        isActive: 'isActive',
        ended: 'ended',
        endsAt: 'endsAt',
        giveawayId: 'giveawayId',
        userId: 'userId',
    });
    return {
        giveaways: table('giveaways'),
        giveawayParticipants: table('giveawayParticipants'),
        giveawayWinners: table('giveawayWinners'),
    };
}

function makeDb(seed = {}) {
    const rows = {
        giveaways: [...(seed.giveaways || [])],
        giveawayParticipants: [...(seed.participants || [])],
        giveawayWinners: [...(seed.winners || [])],
    };
    const calls = { inserts: [], updates: [], deletes: [], selects: [] };
    const db = {
        _rows: rows,
        _calls: calls,
        select() {
            return {
                from: (table) => ({
                    where: async (cond) => {
                        calls.selects.push(table.__name);
                        return rows[table.__name].filter((r) => condMatches(cond, r));
                    },
                }),
            };
        },
        insert(table) {
            return {
                values: (obj) => {
                    const p = Promise.resolve().then(() => {
                        calls.inserts.push({ table: table.__name, obj });
                        rows[table.__name].push(obj);
                    });
                    p.onConflictDoNothing = () => p;
                    return p;
                },
            };
        },
        update(table) {
            return {
                set: (obj) => ({
                    where: async (cond) => {
                        calls.updates.push({ table: table.__name, obj, cond });
                        for (const row of rows[table.__name]) {
                            if (condMatches(cond, row)) Object.assign(row, obj);
                        }
                    },
                }),
            };
        },
        delete(table) {
            return {
                where: async (cond) => {
                    calls.deletes.push({ table: table.__name, cond });
                    rows[table.__name] = rows[table.__name].filter((r) => !condMatches(cond, r));
                },
            };
        },
    };
    return db;
}

function makeClient({ guildId = 'guild1', channel = true } = {}) {
    const sent = [];
    const edited = [];
    const messages = {
        async fetch(id) {
            return { id, edit: async (opts) => { edited.push(opts); } };
        },
    };
    const ch = channel ? {
        id: 'chan1',
        guild: { id: guildId, members: { me: {} } },
        messages,
        permissionsFor: () => ({ has: () => true }),
        send: async (opts) => { sent.push(opts); return { id: 'sent-' + sent.length, react: async () => {} }; },
    } : null;
    return {
        user: { id: 'bot' },
        guilds: { cache: new Map([[guildId, {}]]) },
        channels: { fetch: async (id) => (id === 'chan1' ? ch : null) },
        _sent: sent,
        _edited: edited,
    };
}

function makeManager({ client = makeClient(), db = makeDb(), schema = makeSchema() } = {}) {
    const mgr = Object.create(GiveawayManager.prototype);
    mgr.client = client;
    mgr.giveaways = new Map();
    mgr._savedSignatures = new Map();
    mgr._ending = new Set();
    mgr.dbReady = true;
    mgr.db = db;
    mgr.schema = schema;
    return mgr;
}

function activeGiveaway(overrides = {}) {
    return {
        messageId: 'msg1',
        channelId: 'chan1',
        guildId: 'guild1',
        prize: 'Nitro',
        winnerCount: 1,
        endTime: Date.now() + 60_000,
        ended: false,
        active: true,
        participants: new Set(),
        entryEmojiId: ENTRY.id,
        ...overrides,
    };
}

function reaction(emoji, { id = 'msg1', guild = true } = {}) {
    return {
        emoji,
        message: { id, guild: guild ? { members: { fetch: async () => ({ roles: { cache: new Map() } }) }, roles: { cache: new Map() } } : null },
        users: { remove: async () => {} },
    };
}

// ── Emoji resolution ────────────────────────────────────────────────────────

test('resolves gift + giveaway application emojis and verifies animated=true', async () => {
    giveawayEmoji.resetCache();
    const r = await giveawayEmoji.resolve(emojiClient([
        [GIFT.id, 'gift', true],
        [ENTRY.id, 'giveaway', true],
    ]), { force: true });
    assert.equal(r.ok, true);
    assert.equal(r.gift.animated, true);
    assert.equal(r.entry.animated, true);
    assert.equal(r.gift.raw, `<a:gift:${GIFT.id}>`);
    assert.equal(r.entry.raw, `<a:giveaway:${ENTRY.id}>`);
});

test('a static (non-animated) emoji is rejected with an exact reason', async () => {
    giveawayEmoji.resetCache();
    const r = await giveawayEmoji.resolve(emojiClient([
        [GIFT.id, 'gift', false],
        [ENTRY.id, 'giveaway', true],
    ]), { force: true });
    assert.equal(r.ok, false);
    assert.equal(r.gift, null);
    assert.ok(r.reasons.includes('gift_not_animated'));
    assert.equal(r.entry.animated, true);
});

test('a missing emoji is reported, never substituted', async () => {
    giveawayEmoji.resetCache();
    const r = await giveawayEmoji.resolve(emojiClient([[ENTRY.id, 'giveaway', true]]), { force: true });
    assert.equal(r.gift, null);
    assert.ok(r.reasons.includes('gift_missing'));
    assert.equal(giveawayEmoji.formatTitle('Nitro', r.gift), 'Nitro');
});

test('resolution is cached and force refreshes', async () => {
    giveawayEmoji.resetCache();
    let fetches = 0;
    const collection = emojiCollection([[GIFT.id, 'gift', true], [ENTRY.id, 'giveaway', true]]);
    const client = { application: { emojis: { cache: collection, fetch: async () => { fetches++; return collection; } } } };
    await giveawayEmoji.resolve(client, { force: true });
    await giveawayEmoji.resolve(client);
    assert.equal(fetches, 1);
    await giveawayEmoji.resolve(client, { force: true });
    assert.equal(fetches, 2);
});

test('the title is one line with two gifts on each side', () => {
    const gift = { raw: `<a:gift:${GIFT.id}>` };
    assert.equal(
        giveawayEmoji.formatTitle('Nitro Giveaway', gift),
        `<a:gift:${GIFT.id}><a:gift:${GIFT.id}> Nitro Giveaway <a:gift:${GIFT.id}><a:gift:${GIFT.id}>`,
    );
    assert.ok(!giveawayEmoji.formatTitle('Nitro', gift).includes('\n'));
});

test('entry matching compares the custom emoji ID, and accepts 🎉 only for legacy rows', () => {
    assert.equal(giveawayEmoji.matchesEntry({ id: ENTRY.id, name: 'giveaway' }, { entryEmojiId: ENTRY.id }), true);
    assert.equal(giveawayEmoji.matchesEntry({ id: '999', name: 'giveaway' }, { entryEmojiId: ENTRY.id }), false);
    assert.equal(giveawayEmoji.matchesEntry({ name: '🎉' }, { entryEmojiId: ENTRY.id }), false);
    assert.equal(giveawayEmoji.matchesEntry({ name: '🎉' }, { entryEmojiId: null }), true);
    assert.equal(giveawayEmoji.matchesEntry({ name: '🎉' }, { entryEmojiId: '🎉' }), true);
});

// ── Static entry tracking ───────────────────────────────────────────────────

test('a valid human reaction is accepted and persisted', async () => {
    const db = makeDb();
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway());
    const user = { id: 'u1', bot: false, send: async () => {} };

    const handled = await mgr.handleReactionAdd(reaction({ id: ENTRY.id, name: 'giveaway' }), user);
    assert.equal(handled, true);
    assert.equal(mgr.giveaways.get('msg1').participants.has('u1'), true);
    assert.equal(db._rows.giveawayParticipants.length, 1);
    assert.equal(db._rows.giveawayParticipants[0].userId, 'u1');
});

test('duplicate reactions never create a second entry', async () => {
    const db = makeDb();
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway());
    const user = { id: 'u1', bot: false, send: async () => {} };
    await mgr.handleReactionAdd(reaction({ id: ENTRY.id, name: 'giveaway' }), user);
    await mgr.handleReactionAdd(reaction({ id: ENTRY.id, name: 'giveaway' }), user);
    assert.equal(db._rows.giveawayParticipants.length, 1);
});

test('an unrelated emoji is rejected', async () => {
    const db = makeDb();
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway());
    const handled = await mgr.handleReactionAdd(reaction({ id: '999', name: 'tada' }), { id: 'u1', bot: false });
    assert.equal(handled, true);
    assert.equal(db._rows.giveawayParticipants.length, 0);
});

test('bot reactions are ignored', async () => {
    const mgr = makeManager();
    mgr.giveaways.set('msg1', activeGiveaway());
    const handled = await mgr.handleReactionAdd(reaction({ id: ENTRY.id, name: 'giveaway' }), { id: 'bot', bot: true });
    assert.equal(handled, false);
});

test('an expired giveaway rejects the entry', async () => {
    const db = makeDb();
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway({ endTime: Date.now() - 1000 }));
    await mgr.handleReactionAdd(reaction({ id: ENTRY.id, name: 'giveaway' }), { id: 'u1', bot: false });
    assert.equal(db._rows.giveawayParticipants.length, 0);
});

test('removing the reaction removes exactly that entry, and re-adding restores it', async () => {
    const db = makeDb();
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway({ participants: new Set(['u1']) }));
    db._rows.giveawayParticipants.push({ giveawayId: 'msg1', userId: 'u1' });

    await mgr.handleReactionRemove(reaction({ id: ENTRY.id, name: 'giveaway' }), { id: 'u1', bot: false });
    assert.equal(db._rows.giveawayParticipants.length, 0);
    assert.equal(mgr.giveaways.get('msg1').participants.has('u1'), false);

    await mgr.handleReactionAdd(reaction({ id: ENTRY.id, name: 'giveaway' }), { id: 'u1', bot: false, send: async () => {} });
    assert.equal(db._rows.giveawayParticipants.length, 1);
});

test('a DB insert failure keeps the entry in memory instead of discarding it', async () => {
    const db = makeDb();
    db.insert = () => ({ values: () => { throw new Error('db down'); } });
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway());
    const added = await mgr.addParticipant('msg1', 'u1');
    assert.equal(added, true);
    assert.equal(mgr.giveaways.get('msg1').participants.has('u1'), true);
});

test('a DB delete failure keeps the stored entry (DB stays the source of truth)', async () => {
    const db = makeDb();
    db.delete = () => ({ where: async () => { throw new Error('db down'); } });
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway({ participants: new Set(['u1']) }));
    const removed = await mgr.removeParticipant('msg1', 'u1');
    assert.equal(removed, false);
    assert.equal(mgr.giveaways.get('msg1').participants.has('u1'), true);
});

test('a legacy giveaway (no entry_emoji) still accepts the 🎉 reaction', async () => {
    const db = makeDb();
    const mgr = makeManager({ db });
    mgr.giveaways.set('msg1', activeGiveaway({ entryEmojiId: null }));
    await mgr.handleReactionAdd(reaction({ name: '🎉' }), { id: 'u1', bot: false, send: async () => {} });
    assert.equal(db._rows.giveawayParticipants.length, 1);
});

// ── Ending ──────────────────────────────────────────────────────────────────

test('ending uses persisted entries a cluster never saw (no false "no one entered")', async () => {
    const db = makeDb({ participants: [
        { giveawayId: 'msg1', userId: 'u1' },
        { giveawayId: 'msg1', userId: 'u2' },
    ] });
    const client = makeClient();
    const mgr = makeManager({ client, db });
    mgr.giveaways.set('msg1', activeGiveaway({ participants: new Set() }));

    const originalQuery = communityPool.query;
    communityPool.query = async () => ({ rowCount: 1, rows: [{ id: 1 }] });
    let ok;
    try {
        ok = await mgr.endGiveaway('msg1');
    } finally {
        communityPool.query = originalQuery;
    }
    assert.equal(ok, true);
    assert.equal(client._sent.length, 1);
    assert.match(client._sent[0].content, /You won the \*\*Nitro\*\*/);
    assert.equal(db._rows.giveawayWinners.length, 1, 'winner is persisted');
    assert.equal(client._edited.length, 1, 'the giveaway message is edited to the ended state');
});

test('ending with no valid entrants keeps the no-winner announcement', async () => {
    const db = makeDb();
    const client = makeClient();
    const mgr = makeManager({ client, db });
    mgr.giveaways.set('msg1', activeGiveaway());
    const originalQuery = communityPool.query;
    communityPool.query = async () => ({ rowCount: 1, rows: [{ id: 1 }] });
    let ok;
    try {
        ok = await mgr.endGiveaway('msg1');
    } finally {
        communityPool.query = originalQuery;
    }
    assert.equal(ok, true);
    assert.match(String(client._sent[0]), /No one entered/i);
    assert.equal(db._rows.giveawayWinners.length, 0);
});

test('a completion already claimed by another cluster is not announced twice', async () => {
    const db = makeDb();
    const client = makeClient();
    const mgr = makeManager({ client, db });
    mgr.giveaways.set('msg1', activeGiveaway({ participants: new Set(['u1']) }));
    const originalQuery = communityPool.query;
    communityPool.query = async () => ({ rowCount: 0, rows: [] });
    try {
        const ok = await mgr.endGiveaway('msg1');
        assert.equal(ok, false);
        assert.equal(client._sent.length, 0);
        assert.equal(client._edited.length, 0);
    } finally {
        communityPool.query = originalQuery;
    }
});

test('a cluster that does not serve the guild skips completion without claiming', async () => {
    const db = makeDb();
    const client = makeClient({ guildId: 'other-guild' });
    client.channels.fetch = async () => null;
    const mgr = makeManager({ client, db });
    mgr.giveaways.set('msg1', activeGiveaway({ participants: new Set(['u1']) }));
    const ok = await mgr.endGiveaway('msg1');
    assert.equal(ok, false);
    assert.equal(db._calls.updates.length, 0, 'must not claim a completion it cannot announce');
});

test('loadGiveaways restores entries and the entry emoji from the database', async () => {
    const db = makeDb({
        giveaways: [{
            messageId: 'msg9', channelId: 'chan1', guildId: 'guild1', prize: 'Steam',
            description: '', winnerCount: 1, hostId: 'bot', isActive: true, ended: false,
            endsAt: new Date(Date.now() + 60_000), entryEmoji: ENTRY.id,
        }],
        participants: [{ giveawayId: 'msg9', userId: 'u1' }],
    });
    const client = makeClient();
    client.guilds.cache.set('guild1', {});
    const mgr = makeManager({ client, db });
    mgr.startCheckingGiveaways = () => {};
    await mgr.loadGiveaways();
    const g = mgr.giveaways.get('msg9');
    assert.ok(g);
    assert.equal(g.participants.has('u1'), true);
    assert.equal(g.entryEmojiId, ENTRY.id);
});

// ── Live giveaways ──────────────────────────────────────────────────────────

function liveManagerWithPool() {
    const mgr = new LiveGiveawayManager(null);
    mgr.dbReady = false; // memory mode unless a test overrides the pool
    mgr._emojis = {
        entry: { id: ENTRY.id, name: 'giveaway', animated: true, raw: `<a:giveaway:${ENTRY.id}>` },
        gift: { id: GIFT.id, name: 'gift', animated: true, raw: `<a:gift:${GIFT.id}>` },
        ok: true,
        reasons: [],
    };
    return mgr;
}

test('the live embed uses the single-line gift title and the animated entry emoji', () => {
    const mgr = liveManagerWithPool();
    const g = {
        giveawayId: 'lg1', passCode: 'ABC123', prize: 'Nitro', description: null,
        creatorId: 'u1', winnerCount: 1, isActive: true, ended: false, endsAt: null,
        participants: new Set(),
    };
    const embed = mgr.createGiveawayEmbed(g, 0, [], false).toJSON();
    assert.equal(embed.title, `<a:gift:${GIFT.id}><a:gift:${GIFT.id}> Nitro <a:gift:${GIFT.id}><a:gift:${GIFT.id}>`);
    assert.ok(!embed.title.includes('\n'));
    assert.ok(JSON.stringify(embed).includes(`<a:giveaway:${ENTRY.id}>`));
});

test('a live giveaway reaction joins the giveaway, and removal leaves it', async () => {
    const mgr = liveManagerWithPool();
    const g = {
        giveawayId: 'lg1', passCode: 'ABC', prize: 'Nitro', creatorId: 'u1', winnerCount: 1,
        isActive: true, ended: false, endsAt: null, messageId: 'msg1', channelId: 'chan1',
        entryEmojiId: ENTRY.id, participants: new Set(),
    };
    mgr.giveaways.set('lg1', g);

    const handled = await mgr.handleReactionAdd({ emoji: { id: ENTRY.id, name: 'giveaway' }, message: { id: 'msg1' } }, { id: 'p1', bot: false });
    assert.equal(handled, true);
    assert.equal(g.participants.has('p1'), true);

    await mgr.handleReactionRemove({ emoji: { id: ENTRY.id, name: 'giveaway' }, message: { id: 'msg1' } }, { id: 'p1', bot: false });
    assert.equal(g.participants.has('p1'), false);
});

test('live ending re-reads persisted entries and claims exactly once', async () => {
    const mgr = liveManagerWithPool();
    mgr.dbReady = true;
    const g = {
        giveawayId: 'lg1', passCode: 'ABC', prize: 'Nitro', creatorId: 'u1', winnerCount: 2,
        isActive: true, ended: false, endsAt: null, messageId: null, channelId: null,
        guildId: null, participants: new Set(),
    };
    mgr.giveaways.set('lg1', g);
    let claims = 0;
    const originalQuery = livePool.query;
    livePool.query = async (sql) => {
        if (sql.includes('SELECT user_id')) return { rows: [{ user_id: 'p1' }, { user_id: 'p2' }] };
        if (sql.includes('UPDATE live_giveaways')) { claims++; return { rows: [{ id: 1 }] }; }
        return { rows: [] };
    };
    try {
        const result = await mgr._finalize(g);
        assert.equal(result.success, true);
        assert.deepEqual(result.participants.sort(), ['p1', 'p2']);
        assert.equal(claims, 1);
    } finally {
        livePool.query = originalQuery;
    }
});

test('live ending is skipped when another cluster already claimed it', async () => {
    const mgr = liveManagerWithPool();
    mgr.dbReady = true;
    const g = {
        giveawayId: 'lg2', passCode: 'ABC', prize: 'Nitro', creatorId: 'u1', winnerCount: 1,
        isActive: true, ended: false, endsAt: null, messageId: null, channelId: null,
        guildId: null, participants: new Set(['p1']),
    };
    const originalQuery = livePool.query;
    livePool.query = async (sql) => (sql.includes('UPDATE live_giveaways') ? { rows: [] } : { rows: [] });
    try {
        const result = await mgr._finalize(g);
        assert.equal(result.success, false);
    } finally {
        livePool.query = originalQuery;
    }
});

// ── Event wiring ────────────────────────────────────────────────────────────

test('the reaction event resolves partials and routes to the static manager', async () => {
    const handler = require('../events/messageReactionAdd');
    let fetched = false;
    let called = false;
    const reactionObj = {
        partial: true,
        async fetch() { fetched = true; },
        emoji: { id: ENTRY.id, name: 'giveaway' },
        message: { id: 'msg1', partial: true, async fetch() {} },
        client: {
            giveawayManager: { handleReactionAdd: async () => { called = true; return true; } },
        },
    };
    await handler.execute(reactionObj, { id: 'u1', bot: false });
    assert.equal(fetched, true);
    assert.equal(called, true);
});

test('the migration adds the unique participant index and entry emoji columns', () => {
    const fs = require('node:fs');
    const sql = fs.readFileSync('migrations/0039_giveaway_emoji_upgrade.sql', 'utf8');
    assert.match(sql, /giveaway_participants_unique/);
    assert.match(sql, /entry_emoji/);
    assert.match(sql, /live_giveaway_winners_unique/);
});

test('a claim failure (database down) never announces a completion', async () => {
    const db = makeDb();
    const client = makeClient();
    const mgr = makeManager({ client, db });
    mgr.giveaways.set('msg1', activeGiveaway({ participants: new Set(['u1']) }));
    const originalQuery = communityPool.query;
    communityPool.query = async () => { throw new Error('db down'); };
    try {
        const ok = await mgr.endGiveaway('msg1');
        assert.equal(ok, false);
        assert.equal(client._sent.length, 0);
    } finally {
        communityPool.query = originalQuery;
    }
});
