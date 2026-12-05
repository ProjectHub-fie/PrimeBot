// Data-layer tests for the Integration Hub.
//
// There is no PostgreSQL in CI, so the pg pool is replaced with an in-memory
// stub that records every statement. The assertions focus on the two things the
// data layer is responsible for:
//
//   • guild isolation — every statement that touches a guild row includes
//     guild_id and binds the caller's guild id as $1
//   • the cluster-safety primitives — the UNIQUE dedupe claim and the
//     distributed rate-limit counter

const test = require('node:test');
const assert = require('node:assert/strict');

function createFakePool() {
    const calls = [];
    const state = {
        events: new Set(),
        rate: new Map(),
        permissions: new Map(),
        integrations: [],
    };

    const rowsFor = (sql, params) => {
        const s = String(sql);
        if (/FROM integration_permissions/.test(s)) {
            const out = [];
            for (const [key, enabled] of state.permissions) {
                const [guild, permission] = key.split('|');
                if (guild === params[0]) out.push({ permission, enabled });
            }
            return out;
        }
        if (/FROM integrations/.test(s) && /WHERE guild_id = \$1 AND id = \$2/.test(s)) {
            const row = state.integrations.find((i) => String(i.guild_id) === params[0] && Number(i.id) === Number(params[1]));
            return row ? [row] : [];
        }
        if (/FROM integrations/.test(s)) {
            return state.integrations.filter((i) => String(i.guild_id) === params[0]);
        }
        return [];
    };

    const pool = {
        calls,
        state,
        async query(sql, params = []) {
            calls.push({ sql: String(sql), params });
            const s = String(sql);

            if (/INSERT INTO integration_events/.test(s) && /ON CONFLICT/.test(s)) {
                const key = params[4];
                if (state.events.has(key)) return { rows: [], rowCount: 0 };
                state.events.add(key);
                return { rows: [{ id: 1, guild_id: params[0], event_type: params[2], dedupe_key: key }], rowCount: 1 };
            }
            if (/INSERT INTO integration_rate_limits/.test(s)) {
                const key = `${params[0]}|${params[1]}`;
                const count = (state.rate.get(key) || 0) + 1;
                state.rate.set(key, count);
                return { rows: [{ count, window_start: new Date() }], rowCount: 1 };
            }
            if (/INSERT INTO integration_permissions/.test(s)) {
                state.permissions.set(`${params[0]}|${params[1]}`, params[2]);
                return { rows: [{ permission: params[1], enabled: params[2] }], rowCount: 1 };
            }
            if (/INSERT INTO integrations/.test(s) && /RETURNING \*/.test(s)) {
                const row = {
                    id: state.integrations.length + 1,
                    guild_id: params[0], kind: params[1], provider: params[2], name: params[3],
                    base_url: params[4], config: JSON.parse(params[5] || '{}'),
                    enabled: true, created_at: new Date(), updated_at: new Date(),
                };
                state.integrations.push(row);
                return { rows: [row], rowCount: 1 };
            }
            if (/INSERT INTO integration_credentials/.test(s)) {
                return { rows: [{ id: 1, name: params[2], mask: params[4], updated_at: new Date() }], rowCount: 1 };
            }
            if (/SELECT id FROM integrations/.test(s)) {
                const found = state.integrations.some((i) => String(i.guild_id) === params[0] && Number(i.id) === Number(params[1]));
                return { rows: found ? [{ id: params[1] }] : [], rowCount: found ? 1 : 0 };
            }
            if (/FROM integration_credentials c/.test(s)) {
                return { rows: [{ secret_ciphertext: 'v1.a.b.c' }], rowCount: 1 };
            }
            if (/DELETE FROM integrations/.test(s)) {
                return { rows: [], rowCount: 1 };
            }
            if (/DELETE FROM integration_endpoints/.test(s)) {
                return { rows: [], rowCount: 1 };
            }
            if (/DELETE FROM integration_events|DELETE FROM integration_logs|DELETE FROM integration_command_executions/.test(s)) {
                return { rows: [], rowCount: 3 };
            }
            if (/COUNT\(\*\)/.test(s)) {
                return { rows: [{ n: 0 }], rowCount: 1 };
            }
            return { rows: rowsFor(sql, params), rowCount: 0 };
        },
        async connect() {
            const client = {
                query: async (sql, params = []) => pool.query(sql, params),
                release() {},
            };
            return client;
        },
    };
    return pool;
}

const fake = createFakePool();
const dbPath = require.resolve('../server/integrationDb');
require.cache[dbPath] = {
    id: dbPath,
    filename: dbPath,
    loaded: true,
    exports: { integrationPool: fake, ensureIntegrationTables: async () => {} },
};

const repo = require('../utils/integrations/repo');

const GUILD = '111111111111111111';
const OTHER = '222222222222222222';

test('listIntegrations is scoped to the caller guild', async () => {
    await repo.listIntegrations(GUILD);
    const call = fake.calls.at(-1);
    assert.match(call.sql, /WHERE guild_id = \$1/);
    assert.equal(call.params[0], GUILD);
});

test('getIntegration cannot read another guild row', async () => {
    fake.state.integrations.push({
        id: 7, guild_id: GUILD, kind: 'custom', name: 'Mine', base_url: 'https://x.test',
        enabled: true, config: {}, created_at: new Date(),
    });
    assert.ok(await repo.getIntegration(GUILD, 7));
    assert.equal(await repo.getIntegration(OTHER, 7), null);
    const call = fake.calls.at(-1);
    assert.match(call.sql, /guild_id = \$1 AND id = \$2/);
    assert.deepEqual(call.params, [OTHER, 7]);
});

test('createIntegration persists the guild id', async () => {
    const created = await repo.createIntegration(GUILD, { name: 'Hook', baseUrl: 'https://api.test', createdBy: 'u1' });
    assert.equal(created.guildId, GUILD);
    const call = fake.calls.at(-1);
    assert.equal(call.params[0], GUILD);
});

test('deleteIntegration deletes children and parent only for this guild', async () => {
    const ok = await repo.deleteIntegration(GUILD, 7);
    assert.equal(ok, true);
    const deletes = fake.calls.filter((c) => /DELETE FROM/.test(c.sql));
    assert.ok(deletes.length >= 3);
    for (const call of deletes) {
        assert.match(call.sql, /guild_id = \$/);
        assert.ok(call.params.map(String).includes(GUILD), 'every delete binds the caller guild id');
    }
});

test('setCredential refuses an integration owned by another guild', async () => {
    fake.state.integrations.push({
        id: 99, guild_id: GUILD, kind: 'custom', name: 'Other', base_url: 'https://x.test',
        enabled: true, config: {}, created_at: new Date(),
    });
    const res = await repo.setCredential(OTHER, 99, 'token', 'v1.aa.bb.cc', '••••');
    assert.equal(res, null);
    // No INSERT may follow a failed ownership check.
    assert.ok(!fake.calls.some((c) => /INSERT INTO integration_credentials/.test(c.sql) && c.params[1] === OTHER));
});

test('getCredentialRow joins through integrations so a cross-guild read finds nothing', async () => {
    const envelope = await repo.getCredentialRow(GUILD, 1, 'token');
    assert.equal(envelope, 'v1.a.b.c');
    const call = fake.calls.at(-1);
    assert.match(call.sql, /JOIN integrations i ON i\.id = c\.integration_id AND i\.guild_id = c\.guild_id/);
    assert.match(call.sql, /c\.guild_id = \$1/);
});

test('guild permissions default to allowed and honour overrides', async () => {
    const defaults = await repo.getGuildPermissions(GUILD);
    assert.equal(defaults.read, true);
    assert.equal(defaults.shell, true);
    await repo.setGuildPermission(GUILD, 'shell', false);
    const after = await repo.getGuildPermissions(GUILD);
    assert.equal(after.shell, false);
    assert.equal(after.read, true);
});

test('claimEvent inserts once and returns null for a duplicate dedupe key', async () => {
    const first = await repo.claimEvent({ guildId: GUILD, eventType: 'member.joined', dedupeKey: 'dup-key', payload: { a: 1 } });
    assert.ok(first);
    const second = await repo.claimEvent({ guildId: GUILD, eventType: 'member.joined', dedupeKey: 'dup-key', payload: { a: 1 } });
    assert.equal(second, null);
    const call = fake.calls.at(-1);
    assert.match(call.sql, /ON CONFLICT \(dedupe_key\) DO NOTHING/);
});

test('consumeRateLimit counts in the database and denies past the limit', async () => {
    const a = await repo.consumeRateLimit(GUILD, 'api', 2, 60);
    const b = await repo.consumeRateLimit(GUILD, 'api', 2, 60);
    const c = await repo.consumeRateLimit(GUILD, 'api', 2, 60);
    assert.equal(a.allowed, true);
    assert.equal(b.allowed, true);
    assert.equal(c.allowed, false);
    assert.equal(c.count, 3);
    const call = fake.calls.at(-1);
    assert.match(call.sql, /ON CONFLICT \(guild_id, bucket, window_start\)/);
});

test('listEvents always filters by guild and caps the limit', async () => {
    await repo.listEvents(GUILD, { limit: 9999 });
    const call = fake.calls.at(-1);
    assert.match(call.sql, /WHERE guild_id = \$1/);
    assert.equal(call.params.at(-1), 200);
});

test('cleanupOldRecords bounds every delete by the retention window', async () => {
    const out = await repo.cleanupOldRecords(7);
    assert.equal(out.logs, 3);
    const deletes = fake.calls.filter((c) => /INTERVAL '1 day'/.test(c.sql) && c.params.length > 0);
    assert.ok(deletes.length >= 3);
    for (const call of deletes) assert.equal(call.params[0], 7);
});
