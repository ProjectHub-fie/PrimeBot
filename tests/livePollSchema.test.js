// Live Polls schema drift.
//
// Production logged `column "guild_id" does not exist` from the expiration
// sweep. The Drizzle schema has guild_id and entry_emoji, but the 0000
// migration and the old self-create did not, and CREATE TABLE IF NOT EXISTS
// never adds columns to an existing table. These tests pin the in-place
// reconciliation and make future schema drift fail in CI.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const LivePollManager = require('../utils/livePollManager');
const { LIVE_POLL_TABLES_SQL, ensureLivePollTables } = LivePollManager;

const ROOT = path.join(__dirname, '..');

function drizzleLivePollColumns() {
    const schema = fs.readFileSync(path.join(ROOT, 'shared', 'schema.js'), 'utf8');
    const start = schema.indexOf("const livePolls = pgTable('live_polls', {");
    assert.notEqual(start, -1, 'livePolls definition must exist');
    const end = schema.indexOf('\n});', start);
    assert.notEqual(end, -1, 'livePolls definition must close');
    const block = schema.slice(start, end);
    return [...block.matchAll(/(?:serial|varchar|text|boolean|timestamp|integer)\('([a-z_]+)'/g)]
        .map(match => match[1]);
}

test('the self-create SQL covers every livePolls Drizzle column', () => {
    const columns = drizzleLivePollColumns();
    assert.ok(columns.includes('guild_id'), 'guild_id is in the Drizzle schema');
    assert.ok(columns.includes('entry_emoji'), 'entry_emoji is in the Drizzle schema');
    for (const column of columns) {
        const present = new RegExp(`"${column}"|\\b${column}\\b`, 'i').test(LIVE_POLL_TABLES_SQL);
        assert.ok(present, `LIVE_POLL_TABLES_SQL is missing the live_polls.${column} column`);
    }
});

test('existing live_polls tables are altered in place, never recreated', () => {
    assert.match(LIVE_POLL_TABLES_SQL, /ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "guild_id"/);
    assert.match(LIVE_POLL_TABLES_SQL, /ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "entry_emoji"/);
    assert.match(LIVE_POLL_TABLES_SQL, /live_polls_active_expires_idx/);
    assert.doesNotMatch(LIVE_POLL_TABLES_SQL, /\bDROP\s+TABLE\b/i);
    assert.doesNotMatch(LIVE_POLL_TABLES_SQL, /\bTRUNCATE\b/i);
    assert.doesNotMatch(LIVE_POLL_TABLES_SQL, /\bDELETE\s+FROM\b/i);
});

test('ensureLivePollTables runs the reconciliation exactly once per call', async () => {
    const calls = [];
    await ensureLivePollTables({ query: async (sql) => { calls.push(sql); } });
    assert.equal(calls.length, 1);
    assert.equal(calls[0], LIVE_POLL_TABLES_SQL);
    assert.match(calls[0], /ADD COLUMN IF NOT EXISTS "guild_id"/);
});

test('the managed migration carries the same non-destructive repair', () => {
    const file = path.join(ROOT, 'migrations', '0043_fix_live_poll_schema.sql');
    assert.ok(fs.existsSync(file), 'the repair migration must exist');
    const sql = fs.readFileSync(file, 'utf8');
    assert.match(sql, /ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "guild_id"/);
    assert.match(sql, /ALTER TABLE "live_polls" ADD COLUMN IF NOT EXISTS "entry_emoji"/);
    assert.match(sql, /live_polls_active_expires_idx/);
    assert.doesNotMatch(sql, /\bDROP\s+TABLE\b/i);
    assert.doesNotMatch(sql, /\bTRUNCATE\b/i);
    assert.doesNotMatch(sql, /\bDELETE\s+FROM\b/i);
});
