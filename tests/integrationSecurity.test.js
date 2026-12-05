// Security + execution tests for the Integration Hub.
//
// Covers the credential vault, SSRF protection, request validation, the API
// engine, webhook signing/retries and the restricted shell runner. The database
// layer is stubbed (no PostgreSQL in CI) but every security-critical module runs
// its REAL code — the transport/resolver seams are injected so no network is
// touched.

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');

// ── Repository stub (in-memory) ─────────────────────────────────────────────
const db = {
    credentials: new Map(),
    settings: new Map(),
    templates: new Map(),
    events: new Set(),
    logs: [],
    executions: [],
    usage: [],
    webhooks: new Map(),
    outgoing: [],
    marked: [],
    eventsById: new Map(),
    nextEventId: 1,
};

const repoStub = {
    async getCredentialRow(guildId, integrationId, name) {
        return db.credentials.get(`${guildId}:${integrationId}:${name}`) || null;
    },
    async addLog(guildId, entry) { db.logs.push({ guildId, ...entry }); },
    async bumpUsage(guildId, entry) { db.usage.push({ guildId, ...entry }); },
    async consumeRateLimit(guildId, bucket, limit) {
        const key = `${guildId}:${bucket}`;
        const count = (db.rateCounts?.get(key) || 0) + 1;
        if (!db.rateCounts) db.rateCounts = new Map();
        db.rateCounts.set(key, count);
        return { allowed: count <= limit, count, limit, resetAt: new Date(Date.now() + 60000).toISOString() };
    },
    async listEnabledOutgoing() { return db.outgoing; },
    async claimEvent(rec) {
        if (db.events.has(rec.dedupeKey)) return null;
        db.events.add(rec.dedupeKey);
        const row = { id: db.nextEventId++, ...rec };
        db.eventsById.set(row.id, row);
        return row;
    },
    async markEvent(id, status, extra = {}) {
        db.marked.push({ id, status, ...extra });
        const row = db.eventsById.get(id);
        if (row) Object.assign(row, { status, ...extra });
    },
    async getWebhookRow(guildId, id) {
        return db.webhooks.get(Number(id)) || null;
    },
    async getWebhookByToken(token) {
        for (const row of db.webhooks.values()) if (row.token === token) return row;
        return null;
    },
    async getSetting(key, fallback = null) { return db.settings.has(key) ? db.settings.get(key) : fallback; },
    async setSetting(key, value) { db.settings.set(key, value); return value; },
    async getTemplate(id) { return db.templates.get(Number(id)) || null; },
    async addExecution(guildId, data) {
        db.executions.push({ guildId, ...data });
        return { id: db.executions.length };
    },
};

const repoPath = require.resolve('../utils/integrations/repo');
require.cache[repoPath] = { id: repoPath, filename: repoPath, loaded: true, exports: repoStub };

const vault = require('../utils/integrations/vault');
const { assertSafeUrl, isPrivateIp, safeRequest, SsrfError } = require('../utils/integrations/safeHttp');
const {
    normalizeEndpoint, buildAuthHeaders, validateArgs, ValidationError,
} = require('../utils/integrations/validators');
const apiEngine = require('../utils/integrations/apiEngine');
const webhooks = require('../utils/integrations/webhookManager');
const shellRunner = require('../utils/integrations/shellRunner');

const GUILD = '111111111111111111';
const INTEGRATION = { id: 5, guildId: GUILD, kind: 'custom', provider: null, name: 'Test', baseUrl: 'https://api.example.com', enabled: true, config: { authType: 'bearer' } };

// ── Transport helper (no network) ──────────────────────────────────────────
function makeTransport({ status = 200, body = '{"ok":true}', headers = { 'content-type': 'application/json' }, failTimes = 0, failCode = 'network' } = {}) {
    let calls = 0;
    const fn = (options, onResponse) => {
        const req = new EventEmitter();
        req.write = () => {};
        req.destroy = () => {};
        req.end = () => {
            calls += 1;
            setImmediate(() => {
                if (calls <= failTimes) {
                    req.emit('error', new Error(failCode === 'timeout' ? 'timeout' : 'socket hang up'));
                    return;
                }
                const res = new EventEmitter();
                res.statusCode = status;
                res.headers = headers;
                res.destroy = () => {};
                res.resume = () => {};
                onResponse(res);
                setImmediate(() => {
                    if (body) res.emit('data', Buffer.from(body));
                    res.emit('end');
                });
            });
        };
        return req;
    };
    fn.calls = () => calls;
    return fn;
}

const lookupOk = async () => [{ address: '93.184.216.34', family: 4 }];

// ── Credential vault ────────────────────────────────────────────────────────

test('vault fails closed when no master key is configured', () => {
    delete process.env.INTEGRATION_ENCRYPTION_KEY;
    vault.resetKeyCache();
    assert.equal(vault.isConfigured(), false);
    assert.throws(() => vault.encryptSecret('secret'), (err) => err.code === 'vault_unconfigured');
});

test('vault round-trips a secret with AES-256-GCM and never stores plaintext', () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'a'.repeat(64);
    vault.resetKeyCache();
    const envelope = vault.encryptSecret('super-secret-token', { guildId: GUILD, integrationId: 5, name: 'token' });
    assert.match(envelope, /^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/);
    assert.ok(!envelope.includes('super-secret-token'));
    assert.equal(vault.decryptSecret(envelope, { guildId: GUILD, integrationId: 5, name: 'token' }), 'super-secret-token');
});

test('vault refuses to decrypt under a different context (row copied elsewhere)', () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'a'.repeat(64);
    vault.resetKeyCache();
    const envelope = vault.encryptSecret('value', { guildId: GUILD, integrationId: 5, name: 'token' });
    assert.throws(() => vault.decryptSecret(envelope, { guildId: '999', integrationId: 5, name: 'token' }), (err) => err.code === 'decrypt_failed');
});

test('vault masks secrets and never reveals the full value', () => {
    assert.equal(vault.maskSecret('abcdefghijklmnop'), '••••••••mnop');
    assert.equal(vault.maskSecret('short'), '••••');
    assert.ok(!vault.maskSecret('abcdefghijklmnop').includes('abcdefghijkl'));
});

test('a passphrase key is stretched deterministically and a wrong key fails', () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'a long passphrase for primebot';
    vault.resetKeyCache();
    const envelope = vault.encryptSecret('x', 'ctx');
    assert.equal(vault.decryptSecret(envelope, 'ctx'), 'x');
    process.env.INTEGRATION_ENCRYPTION_KEY = 'a different passphrase';
    vault.resetKeyCache();
    assert.throws(() => vault.decryptSecret(envelope, 'ctx'));
});

// ── SSRF protection ─────────────────────────────────────────────────────────

test('private and reserved IP literals are detected (IPv4 + IPv6)', () => {
    for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1']) {
        assert.equal(isPrivateIp(ip), true, `${ip} must be private`);
    }
    for (const ip of ['::1', 'fc00::1', 'fd12::1', 'fe80::1', '::ffff:192.168.0.1']) {
        assert.equal(isPrivateIp(ip), true, `${ip} must be private`);
    }
    assert.equal(isPrivateIp('8.8.8.8'), false);
    assert.equal(isPrivateIp('2606:4700:4700::1111'), false);
});

test('assertSafeUrl rejects plain HTTP, localhost, metadata hosts and URL credentials', () => {
    delete process.env.INTEGRATION_ALLOW_HTTP;
    assert.throws(() => assertSafeUrl('http://example.com'), (e) => e.code === 'https_required');
    assert.throws(() => assertSafeUrl('https://localhost/x'), (e) => e.code === 'private_host');
    assert.throws(() => assertSafeUrl('https://metadata.google.internal/'), (e) => e.code === 'metadata_host');
    assert.throws(() => assertSafeUrl('https://user:pass@example.com/'), (e) => e.code === 'url_credentials');
    assert.throws(() => assertSafeUrl('https://169.254.169.254/latest/meta-data'), (e) => e.code === 'private_address');
    assert.throws(() => assertSafeUrl('https://example.com:8080/'), (e) => e.code === 'blocked_port');
    assert.ok(assertSafeUrl('https://api.example.com/v1'));
});

test('safeRequest refuses a host that resolves to a private address', async () => {
    await assert.rejects(
        safeRequest({
            url: 'https://rebind.example.com/',
            _lookup: async () => [{ address: '10.1.2.3', family: 4 }],
            _transport: makeTransport(),
        }),
        (err) => err instanceof SsrfError && err.code === 'private_address'
    );
});

test('safeRequest refuses to follow a redirect into a private address', async () => {
    const transport = makeTransport({ status: 302, headers: { location: 'https://127.0.0.1/admin' }, body: '' });
    await assert.rejects(
        safeRequest({ url: 'https://example.com/', _lookup: lookupOk, _transport: transport }),
        (err) => err instanceof SsrfError && err.code === 'private_address'
    );
});

test('safeRequest caps the response size and flags truncation', async () => {
    const res = await safeRequest({
        url: 'https://example.com/', _lookup: lookupOk,
        _transport: makeTransport({ status: 200, body: 'x'.repeat(5000) }),
        maxBytes: 1024,
    });
    assert.equal(res.truncated, true);
    assert.ok(res.body.length <= 1024);
});

// ── Request validation ──────────────────────────────────────────────────────

test('normalizeEndpoint rejects traversal, absolute paths and forbidden headers', () => {
    assert.throws(() => normalizeEndpoint({ name: 'x', path: '/a/../b' }, { limits: {} }), (e) => e.code === 'path_traversal');
    assert.throws(() => normalizeEndpoint({ name: 'x', path: 'https://evil.test' }, { limits: {} }), (e) => e.code === 'absolute_path');
    assert.throws(() => normalizeEndpoint({ name: 'x', headers: { Host: 'evil' } }, { limits: {} }), (e) => e.code === 'forbidden_header');
    assert.throws(() => normalizeEndpoint({ name: 'x', headers: { Authorization: 'Bearer x' } }, { limits: {} }), (e) => e.code === 'forbidden_header');
    assert.throws(() => normalizeEndpoint({ name: 'x', method: 'TRACE' }, { limits: {} }), (e) => e.code === 'bad_method');
});

test('normalizeEndpoint accepts a valid definition', () => {
    const ep = normalizeEndpoint({
        name: 'List issues', method: 'post', path: 'repos/{owner}/{repo}/issues',
        headers: { Accept: 'application/json' }, query: { state: 'open' }, body: '{}',
        timeoutMs: 5000, expectedFormat: 'json',
    }, { limits: { defaultTimeoutMs: 15000 } });
    assert.equal(ep.method, 'POST');
    assert.equal(ep.path, '/repos/{owner}/{repo}/issues');
    assert.equal(ep.timeoutMs, 5000);
});

test('buildAuthHeaders supports api key, bearer, basic and custom headers', () => {
    assert.deepEqual(buildAuthHeaders('api_key', { apiKey: 'k', apiKeyHeader: 'X-Key' }), { 'X-Key': 'k' });
    assert.deepEqual(buildAuthHeaders('bearer', { token: 't' }), { Authorization: 'Bearer t' });
    const basic = buildAuthHeaders('basic', { username: 'u', password: 'p' });
    assert.equal(basic.Authorization, `Basic ${Buffer.from('u:p').toString('base64')}`);
    assert.deepEqual(buildAuthHeaders('custom_headers', { headers: { 'X-Trace': '1' } }), { 'X-Trace': '1' });
    assert.deepEqual(buildAuthHeaders('none', {}), {});
    assert.throws(() => buildAuthHeaders('bearer', {}), (e) => e.code === 'missing_credential');
});

test('shell argument validation enforces type, enum, pattern, range and rejects unknowns', () => {
    const schema = [
        { name: 'host', type: 'string', required: true, maxLength: 20 },
        { name: 'count', type: 'integer', required: false, min: 1, max: 5 },
        { name: 'mode', type: 'enum', enum: ['a', 'b'] },
    ];
    assert.deepEqual(validateArgs(schema, { host: 'example', count: '3', mode: 'a' }), { host: 'example', count: '3', mode: 'a' });
    assert.throws(() => validateArgs(schema, { host: 'x', mode: 'c' }), (e) => e.code === 'bad_enum');
    assert.throws(() => validateArgs(schema, { host: 'x', mode: 'a', count: '9' }), (e) => e.code === 'out_of_range');
    assert.throws(() => validateArgs(schema, { mode: 'a' }), (e) => e.code === 'required');
    assert.throws(() => validateArgs(schema, { host: 'x', mode: 'a', extra: 'y' }), (e) => e.code === 'unknown_arg');
    assert.throws(() => validateArgs(schema, { host: 'x; rm -rf /', mode: 'a' }), (e) => e.code === 'unsafe_chars');
    assert.throws(() => validateArgs(schema, { host: '../../etc/passwd', mode: 'a' }), (e) => e.code === 'path_traversal');
});

// ── API engine ──────────────────────────────────────────────────────────────

test('the engine runs a request with decrypted credentials and returns a preview', async () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'b'.repeat(64);
    vault.resetKeyCache();
    db.credentials.set(`${GUILD}:5:token`, vault.encryptSecret('tok-123', { guildId: GUILD, integrationId: 5, name: 'token' }));
    const transport = makeTransport({ status: 200, body: '{"login":"octocat"}' });
    const result = await apiEngine.executeRequest({
        guildId: GUILD, integration: INTEGRATION,
        endpoint: normalizeEndpoint({ name: 'me', method: 'GET', path: '/user' }, { limits: {} }),
        _test: { lookup: lookupOk, transport },
    });
    assert.equal(result.ok, true);
    assert.equal(result.status, 200);
    assert.equal(result.json.login, 'octocat');
    assert.ok(result.durationMs >= 0);
    // The credential never appears in the returned preview.
    assert.ok(!JSON.stringify(result).includes('tok-123'));
});

test('the engine reports a non-2xx response as an error but still returns the body', async () => {
    const result = await apiEngine.executeRequest({
        guildId: GUILD, integration: INTEGRATION,
        endpoint: normalizeEndpoint({ name: 'me', method: 'GET', path: '/user' }, { limits: {} }),
        _test: { lookup: lookupOk, transport: makeTransport({ status: 404, body: '{"message":"Not Found"}' }) },
    });
    assert.equal(result.ok, false);
    assert.equal(result.status, 404);
    assert.equal(result.json.message, 'Not Found');
});

test('the engine refuses a blocked destination and records an error', async () => {
    const result = await apiEngine.executeRequest({
        guildId: GUILD, integration: INTEGRATION,
        endpoint: normalizeEndpoint({ name: 'meta', method: 'GET', path: '/latest' }, { limits: {} }),
        _test: { lookup: async () => [{ address: '169.254.169.254', family: 4 }] },
    });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'private_address');
    assert.ok(db.logs.some((l) => l.level === 'error'));
});

test('the engine enforces the per-guild distributed rate limit', async () => {
    const prev = process.env.INTEGRATION_RATE_LIMIT_PER_MINUTE;
    process.env.INTEGRATION_RATE_LIMIT_PER_MINUTE = '1';
    db.rateCounts = new Map();
    const endpoint = normalizeEndpoint({ name: 'me', method: 'GET', path: '/user' }, { limits: {} });
    const noAuth = { ...INTEGRATION, config: { authType: 'none' } };
    const first = await apiEngine.executeRequest({ guildId: 'rate-guild', integration: noAuth, endpoint, _test: { lookup: lookupOk, transport: makeTransport() } });
    const second = await apiEngine.executeRequest({ guildId: 'rate-guild', integration: noAuth, endpoint, _test: { lookup: lookupOk, transport: makeTransport() } });
    assert.equal(first.ok, true, `first should run: ${JSON.stringify(first)}`);
    assert.equal(second.ok, false);
    assert.equal(second.reason, 'rate_limited');
    if (prev === undefined) delete process.env.INTEGRATION_RATE_LIMIT_PER_MINUTE;
    else process.env.INTEGRATION_RATE_LIMIT_PER_MINUTE = prev;
});

test('the engine validates a dry run without touching the network', async () => {
    const result = await apiEngine.executeRequest({
        guildId: GUILD, integration: INTEGRATION,
        endpoint: normalizeEndpoint({ name: 'me', method: 'GET', path: '/user' }, { limits: {} }),
        dryRun: true,
    });
    assert.equal(result.ok, true);
    assert.equal(result.dryRun, true);
    assert.match(result.request.url, /^https:\/\/api\.example\.com\/user$/);
});

test('a missing base URL is rejected before any request', async () => {
    const result = await apiEngine.executeRequest({
        guildId: GUILD, integration: { ...INTEGRATION, baseUrl: '' },
        endpoint: normalizeEndpoint({ name: 'x', method: 'GET', path: '/x' }, { limits: {} }),
        _test: { lookup: lookupOk, transport: makeTransport() },
    });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'missing_base_url');
});


test('provider actions map arguments into the query string and omit missing optional ones', () => {
    const withId = apiEngine.buildUrl(
        'https://www.googleapis.com/youtube/v3', 'channels',
        { part: 'snippet,statistics', id: '{id}' }, { id: 'UC12345678901234567890' }
    );
    assert.match(withId, /id=UC12345678901234567890/);
    assert.match(withId, /part=snippet%2Cstatistics/);

    const withoutOptional = apiEngine.buildUrl(
        'https://www.googleapis.com/youtube/v3', 'search',
        { part: 'snippet', q: '{q}', maxResults: '{maxResults}' }, { q: 'primebot' }
    );
    assert.match(withoutOptional, /q=primebot/);
    assert.ok(!withoutOptional.includes('maxResults'));
});

test('provider body templates render only the supplied arguments', () => {
    assert.deepEqual(
        apiEngine.renderBodyTemplate({ tag_name: '{tag_name}', name: '{name}', draft: false }, { tag_name: 'v1.0.0' }),
        { tag_name: 'v1.0.0', draft: false }
    );
});

test('testConnection sends the provider credential as an Authorization header', async () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'e'.repeat(64);
    vault.resetKeyCache();
    db.credentials.set(`${GUILD}:8:token`, vault.encryptSecret('ghp_example', { guildId: GUILD, integrationId: 8, name: 'token' }));
    let seen = null;
    const transport = (options, onResponse) => {
        seen = options;
        const req = new EventEmitter();
        req.write = () => {};
        req.destroy = () => {};
        req.end = () => setImmediate(() => {
            const res = new EventEmitter();
            res.statusCode = 200; res.headers = { 'content-type': 'application/json' };
            res.destroy = () => {}; res.resume = () => {};
            onResponse(res);
            setImmediate(() => { res.emit('data', Buffer.from('{"login":"octocat"}')); res.emit('end'); });
        });
        return req;
    };
    const result = await apiEngine.testConnection({
        guildId: GUILD,
        integration: { id: 8, provider: 'github', baseUrl: 'https://api.github.com', config: {}, enabled: true },
        _test: { lookup: lookupOk, transport },
    });
    assert.equal(result.ok, true);
    assert.equal(seen.headers.Authorization, 'Bearer ghp_example');
    assert.match(seen.path, /^\/user$/);
});

// ── Webhooks ────────────────────────────────────────────────────────────────

test('incoming webhook: unknown token is 404', async () => {
    const res = await webhooks.receiveIncoming({ token: 'nope', rawBody: '{}' });
    assert.equal(res.ok, false);
    assert.equal(res.status, 404);
});

test('incoming webhook: missing, stale and invalid signatures are rejected', async () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'c'.repeat(64);
    vault.resetKeyCache();
    const secret = 'super-secret-signing-key';
    db.webhooks.set(5, {
        id: 5, guild_id: GUILD, token: 'tok-5', enabled: true, action: 'store',
        event_type: 'incoming.webhook', secret_ciphertext: vault.encryptSecret(secret, { guildId: GUILD, name: 'webhook:5' }),
    });
    const body = '{"hello":"world"}';

    const missing = await webhooks.receiveIncoming({ token: 'tok-5', rawBody: body, headers: {} });
    assert.equal(missing.status, 401);

    const staleTs = String(Math.floor(Date.now() / 1000) - 4000);
    const staleSig = webhooks.signPayload(secret, staleTs, body);
    const stale = await webhooks.receiveIncoming({
        token: 'tok-5', rawBody: body,
        headers: { 'x-primebot-timestamp': staleTs, 'x-primebot-signature': `sha256=${staleSig}` },
    });
    assert.equal(stale.status, 401);

    const ts = String(Math.floor(Date.now() / 1000));
    const bad = await webhooks.receiveIncoming({
        token: 'tok-5', rawBody: body,
        headers: { 'x-primebot-timestamp': ts, 'x-primebot-signature': 'sha256=deadbeef' },
    });
    assert.equal(bad.status, 401);
});

test('incoming webhook: a valid signature records the event exactly once', async () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'c'.repeat(64);
    vault.resetKeyCache();
    const secret = 'super-secret-signing-key';
    db.webhooks.set(6, {
        id: 6, guild_id: GUILD, token: 'tok-6', enabled: true, action: 'store',
        event_type: 'incoming.webhook', secret_ciphertext: vault.encryptSecret(secret, { guildId: GUILD, name: 'webhook:6' }),
    });
    const body = JSON.stringify({ event: 'deploy', ok: true });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = webhooks.signPayload(secret, ts, body);
    const headers = { 'x-primebot-timestamp': ts, 'x-primebot-signature': `sha256=${sig}` };

    const first = await webhooks.receiveIncoming({ token: 'tok-6', rawBody: body, headers });
    assert.equal(first.ok, true);
    const replay = await webhooks.receiveIncoming({ token: 'tok-6', rawBody: body, headers });
    assert.equal(replay.ok, true);
    assert.equal(replay.duplicate, true);
});

test('incoming webhook: discord_message action posts to the configured channel', async () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'c'.repeat(64);
    vault.resetKeyCache();
    const secret = 'another-signing-secret';
    db.webhooks.set(7, {
        id: 7, guild_id: GUILD, token: 'tok-7', enabled: true, action: 'discord_message',
        channel_id: '123456789012345678', event_type: 'incoming.webhook',
        secret_ciphertext: vault.encryptSecret(secret, { guildId: GUILD, name: 'webhook:7' }),
    });
    const body = '{"text":"hello"}';
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = webhooks.signPayload(secret, ts, body);
    let posted = null;
    const res = await webhooks.receiveIncoming({
        token: 'tok-7', rawBody: body,
        headers: { 'x-primebot-timestamp': ts, 'x-primebot-signature': `sha256=${sig}` },
        sendDiscordMessage: async (channelId, payload) => { posted = { channelId, payload }; },
    });
    assert.equal(res.ok, true);
    assert.equal(posted.channelId, '123456789012345678');
    assert.deepEqual(posted.payload.allowed_mentions, { parse: [] });
});

test('outgoing webhook: retries then succeeds and records the attempt count', async () => {
    db.events.clear();
    db.marked = [];
    db.outgoing = [{ id: 11, name: 'Deploy hook', url: 'https://hooks.example.com/x', headers: {}, template: {}, guildId: GUILD }];
    db.webhooks.set(11, { id: 11, guild_id: GUILD, secret_ciphertext: null });
    const transport = makeTransport({ status: 200, body: 'ok', failTimes: 2 });
    const res = await webhooks.dispatchEvent({
        guildId: GUILD, eventType: 'member.joined', payload: { userId: '1' },
        dedupeKey: 'evt-retry', _test: { lookup: lookupOk, transport },
    });
    assert.equal(res.dispatched, 1);
    const mark = db.marked.find((m) => m.status === 'sent');
    assert.ok(mark);
    assert.equal(mark.attempts, 3);
});

test('outgoing webhook: a 4xx is not retried', async () => {
    db.events.clear();
    db.marked = [];
    db.outgoing = [{ id: 12, name: 'Bad hook', url: 'https://hooks.example.com/y', headers: {}, template: {}, guildId: GUILD }];
    db.webhooks.set(12, { id: 12, guild_id: GUILD, secret_ciphertext: null });
    const transport = makeTransport({ status: 400, body: 'no', failTimes: 0 });
    const res = await webhooks.dispatchEvent({
        guildId: GUILD, eventType: 'member.left', payload: {},
        dedupeKey: 'evt-400', _test: { lookup: lookupOk, transport },
    });
    assert.equal(res.dispatched, 0);
    const mark = db.marked.find((m) => m.id && m.status === 'failed' && m.attempts === 1);
    assert.ok(mark);
});

test('outgoing webhook: a duplicate event claim is never delivered twice', async () => {
    db.events.clear();
    db.outgoing = [{ id: 13, name: 'Dup hook', url: 'https://hooks.example.com/z', headers: {}, template: {}, guildId: GUILD }];
    db.webhooks.set(13, { id: 13, guild_id: GUILD, secret_ciphertext: null });
    const transport = makeTransport();
    const first = await webhooks.dispatchEvent({ guildId: GUILD, eventType: 'ticket.created', payload: {}, dedupeKey: 'evt-dup', _test: { lookup: lookupOk, transport } });
    const second = await webhooks.dispatchEvent({ guildId: GUILD, eventType: 'ticket.created', payload: {}, dedupeKey: 'evt-dup', _test: { lookup: lookupOk, transport } });
    assert.equal(first.dispatched, 1);
    assert.equal(second.dispatched, 0);
    assert.equal(second.duplicates, 1);
});

test('outgoing webhook: payload templates substitute event fields', () => {
    const body = webhooks.renderTemplate(
        { event: '{event}', guild: '{guildId}', user: '{payload.userId}', nested: '{payload.meta.name}', missing: '{payload.nope}' },
        { event: 'member.joined', guildId: GUILD, timestamp: '123', payload: { userId: '42', meta: { name: 'Ada' } } }
    );
    assert.deepEqual(body, { event: 'member.joined', guild: GUILD, user: '42', nested: 'Ada', missing: '' });
});

// ── Restricted shell runner ────────────────────────────────────────────────

const ECHO = '/bin/echo';
const SLEEP = '/bin/sleep';
const HAS_ECHO = fs.existsSync(ECHO);
const HAS_SLEEP = fs.existsSync(SLEEP);

function shellEnv({ enabled = true, isolation = 'container', binaries = ECHO, kill = false } = {}) {
    if (enabled) process.env.INTEGRATION_SHELL_ENABLED = 'true';
    else delete process.env.INTEGRATION_SHELL_ENABLED;
    if (isolation) process.env.INTEGRATION_SHELL_ISOLATION = isolation;
    else delete process.env.INTEGRATION_SHELL_ISOLATION;
    process.env.INTEGRATION_SHELL_ALLOWED_BINARIES = binaries || '';
    db.settings.set('shell_kill_switch', kill);
}

function addTemplate(overrides = {}) {
    const template = {
        id: 1, name: 'echo', description: '', executable: ECHO, args: [],
        allowedArgs: [{ name: 'text', type: 'string', required: true, maxLength: 100 }],
        allowedGuilds: [], maxTimeoutMs: 5000, maxOutputBytes: 4096,
        environment: 'restricted', permissionLevel: 'owner', sensitive: false, enabled: true,
        ...overrides,
    };
    db.templates.set(template.id, template);
    return template;
}

test('shell is unavailable unless enabled, isolated and allowlisted', async () => {
    shellEnv({ enabled: false });
    const denied = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(denied.status, 'denied');
    assert.equal(denied.reason, 'shell_unavailable');

    shellEnv({ enabled: true, isolation: null });
    const noIsolation = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(noIsolation.reason, 'shell_unavailable');

    shellEnv({ enabled: true, binaries: '' });
    const noBins = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(noBins.reason, 'shell_unavailable');
});

test('the kill switch denies every command', async () => {
    shellEnv({ kill: true });
    addTemplate();
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(res.status, 'denied');
    assert.equal(res.reason, 'shell_unavailable');
    assert.match(res.error, /kill switch/i);
});

test('an executable outside the allowlist is refused', async () => {
    shellEnv();
    addTemplate({ executable: '/usr/bin/curl' });
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(res.status, 'denied');
    assert.equal(res.reason, 'executable_not_allowed');
});

test('a template not authorized for the guild is refused', async () => {
    shellEnv();
    addTemplate({ allowedGuilds: ['999999999999999999'] });
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(res.status, 'denied');
    assert.equal(res.reason, 'guild_not_authorized');
});

test('invalid and injection-style arguments are refused before spawning', async () => {
    shellEnv();
    addTemplate();
    const missing = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: {} });
    assert.equal(missing.reason, 'invalid_arguments');
    const injected = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi; rm -rf /' } });
    assert.equal(injected.reason, 'invalid_arguments');
    assert.equal(db.executions.at(-1).status, 'denied');
});

test('buildArgv keeps every value in its own argv element (no shell string)', () => {
    const argv = shellRunner.buildArgv(
        { args: ['-c', '{count}', '--flag'] },
        { count: '3', text: 'hello world' }
    );
    assert.deepEqual(argv, ['-c', '3', '--flag', 'hello world']);
});

test('the child process environment contains no deployment secrets', () => {
    process.env.INTEGRATION_ENCRYPTION_KEY = 'secret-key-value';
    process.env.DISCORD_TOKEN = 'discord-secret-token';
    const env = shellRunner.buildEnv();
    assert.equal(env.INTEGRATION_ENCRYPTION_KEY, undefined);
    assert.equal(env.DISCORD_TOKEN, undefined);
    assert.equal(env.PATH, '/usr/local/bin:/usr/bin:/bin');
});

test('shell output redacts known secret environment values', () => {
    process.env.DISCORD_TOKEN = 'discord-secret-token';
    assert.equal(shellRunner.redactSensitive('token=discord-secret-token'), 'token=[redacted]');
});

test('an approved command runs and its output is captured', { skip: !HAS_ECHO }, async () => {
    shellEnv();
    addTemplate();
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hello' } });
    assert.equal(res.status, 'completed');
    assert.equal(res.exitCode, 0);
    assert.match(res.stdout, /hello/);
    assert.ok(db.executions.some((e) => e.status === 'completed'));
});

test('a command that exceeds its timeout is killed', { skip: !HAS_SLEEP }, async () => {
    shellEnv({ binaries: `${ECHO},${SLEEP}` });
    addTemplate({ executable: SLEEP, args: ['5'], allowedArgs: [], maxTimeoutMs: 200 });
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: {} });
    assert.equal(res.status, 'timeout');
    assert.ok(res.durationMs < 5000);
});

test('a command that exceeds its output cap is killed and truncated', { skip: !HAS_ECHO }, async () => {
    shellEnv();
    addTemplate({ maxOutputBytes: 512, allowedArgs: [{ name: 'text', type: 'string', required: true, maxLength: 30000 }] });
    // `echo` with a 20 KB argument produces one large write.
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'x'.repeat(20000) } });
    assert.equal(res.status, 'output_limit');
    assert.ok((res.stdout || '').length <= 512);
});

test('a disabled template is refused', async () => {
    shellEnv();
    addTemplate({ enabled: false });
    const res = await shellRunner.executeTemplate({ guildId: GUILD, templateId: 1, args: { text: 'hi' } });
    assert.equal(res.reason, 'template_disabled');
});
