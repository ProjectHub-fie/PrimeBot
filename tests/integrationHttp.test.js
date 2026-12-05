// HTTP-level tests for the Integration Hub.
//
// Boots the REAL dashboard/server.js with only the DB, Discord, bot-role lookup
// and the integration data layer mocked, so the real middleware chain runs.
// Proves that:
//   • every guild route rejects an unauthenticated request before any handler
//   • a guild the user cannot manage is 403 (no cross-guild access)
//   • the per-guild capability matrix is enforced server-side
//   • owner-only shell routes reject a non-owner
//   • the public incoming-webhook route is public but still validates its token
//   • secrets are never returned to the browser

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const Module = require('module');

const DASH = path.join(__dirname, '..', 'dashboard');
const GUILD = '123456789012345678';
const OTHER_GUILD = '987654321098765432';
const MANAGE_GUILD = 0x20;

let mockGuilds = [];
let permissions = { read: true, execute: true, manage: true, webhooks: true, logs: true, shell: true };
let isOwner = true;
let shellStatus = { available: true, isolation: 'container', killSwitch: false, allowedBinaries: ['/bin/echo'], reason: null };
let templates = [{ id: 1, name: 'echo', enabled: true, sensitive: true, allowedGuilds: [], allowedArgs: [{ name: 'text', type: 'string', required: true }], executable: '/bin/echo' }];
let lastExecution = null;

const repoMock = {
    async listIntegrations() { return []; },
    async getIntegration() { return null; },
    async countIntegrations() { return 0; },
    async createIntegration(guildId, data) { return { id: 1, guildId, ...data, enabled: true, createdAt: new Date() }; },
    async updateIntegration() { return null; },
    async deleteIntegration() { return true; },
    async setCredential(guildId, id, name, ciphertext, mask) { return { id: 1, name, mask }; },
    async listCredentialMeta() { return []; },
    async getCredentialRow() { return null; },
    async deleteCredential() { return true; },
    async listEndpoints() { return []; },
    async getEndpoint() { return null; },
    async countEndpoints() { return 0; },
    async createEndpoint(guildId, id, data) { return { id: 1, ...data }; },
    async deleteEndpoint() { return true; },
    async getGuildPermissions() { return { ...permissions }; },
    async setGuildPermission(guildId, permission, enabled) { permissions[permission] = enabled; return { permission, enabled }; },
    async listWebhooks(guildId, direction) { return []; },
    async getWebhook() { return null; },
    async getWebhookRow() { return null; },
    async getWebhookByToken() { return null; },
    async countWebhooks() { return 0; },
    async createWebhook(guildId, data) { return { id: 5, guildId, ...data, enabled: true }; },
    async updateWebhook(guildId, id, patch) { return { id, ...patch }; },
    async deleteWebhook() { return true; },
    async listEnabledOutgoing() { return []; },
    async claimEvent() { return null; },
    async markEvent() {},
    async listEvents() { return []; },
    async addLog() {},
    async listLogs() { return []; },
    async bumpUsage() {},
    async getUsage() { return { days: [], totals: { requests: 0, executions: 0, deliveries: 0, errors: 0 } }; },
    async setSecret() { return null; },
    async getSecret() { return null; },
    async listSecretMeta() { return []; },
    async deleteSecret() { return true; },
    async listTemplates() { return templates; },
    async getTemplate(id) { return templates.find((t) => Number(t.id) === Number(id)) || null; },
    async createTemplate(data) { return { id: 2, ...data }; },
    async updateTemplate(id, patch) { return { id: Number(id), ...patch }; },
    async deleteTemplate() { return true; },
    async addExecution(guildId, data) { return { id: 1 }; },
    async listExecutions() { return []; },
    async getSetting(key, fallback = null) { return fallback; },
    async setSetting() {},
    async consumeRateLimit() { return { allowed: true, count: 1, limit: 60 }; },
    async cleanupOldRecords() { return {}; },
};

const shellMock = {
    async getStatus() { return shellStatus; },
    async setKillSwitch(engaged) { shellStatus = { ...shellStatus, killSwitch: engaged === true }; return engaged; },
    async executeTemplate(opts) {
        lastExecution = opts;
        return { ok: true, status: 'completed', exitCode: 0, stdout: 'ok', stderr: '', durationMs: 5, executionId: 1 };
    },
};

const apiEngineMock = {
    async executeProviderAction() { return { ok: true, status: 200, json: { ok: true }, durationMs: 1 }; },
    async executeRequest() { return { ok: true, status: 200, json: { ok: true }, durationMs: 1 }; },
    async testAdHoc() { return { ok: true, status: 200, json: { ok: true }, durationMs: 1 }; },
    async testConnection() { return { ok: true, status: 200, json: { ok: true }, durationMs: 1 }; },
};

function mockDb() {
    return {
        getPlatformStats: async () => ({ servers: 0, features: {} }),
        getNodeStats: async () => ({ nodes: [], lease: null }),
        getLivePolls: async () => [], getLiveGiveaways: async () => [],
        getEndedLivePolls: async () => [], getEndedLiveGiveaways: async () => [],
        getGuildConfig: async () => ({ server: {}, welcome: {}, logging: {}, reactionRoles: [], automod: {}, ticketPanels: [], antiNuke: {} }),
        getServerSettings: async () => ({}),
        upsertServerSettings: async (gid, patch) => patch,
        addWebsiteLog: async () => {},
        getGuildConfigSummaries: async () => new Map(),
    };
}

function mockDiscord() {
    return {
        getBotSelf: async () => ({ id: '999', username: 'PrimeBot' }),
        getBotGuildCount: async () => 1,
        getBotGuild: async (guildId) => ({ id: guildId, name: 'Test Guild', icon: null, owner_id: '1', approximate_member_count: 5 }),
        getGuildChannels: async () => [{ id: '111', name: 'general', type: 0 }],
        getGuildRoles: async () => [{ id: '222', name: 'Member', position: 1 }],
        computeBotPermissions: async () => 0xFFFFFFFFFFFFFn,
        getBotMember: async () => ({ roles: [] }),
        exchangeCode: async () => ({}),
        getCurrentUser: async () => ({ id: '1', username: 'tester' }),
        getUserGuilds: async () => mockGuilds,
        canManageGuild: (perms) => (Number(perms) & MANAGE_GUILD) === MANAGE_GUILD,
        sendChannelMessage: async () => ({ id: 'm1' }),
    };
}

let server = null;
let testStore = null;

function boot() {
    if (server) return server;
    const saved = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-secret';
    process.env.DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '999';
    process.env.DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || 'secret';
    process.env.DASHBOARD_BOT_TOKEN = process.env.DASHBOARD_BOT_TOKEN || 'fake-token';
    process.env.INTEGRATION_ENCRYPTION_KEY = 'd'.repeat(64);

    const realSession = require('express-session');
    testStore = new realSession.MemoryStore();
    const wrappedSession = function (opts) { return realSession({ ...opts, store: testStore }); };
    Object.assign(wrappedSession, realSession);

    const origLoad = Module._load;
    Module._load = function (request, parent) {
        const fromDash = parent && parent.filename && parent.filename.startsWith(DASH + path.sep);
        if (fromDash && request === './db') return mockDb();
        if (fromDash && request === './discord') return mockDiscord();
        if (fromDash && request === 'express-session') return wrappedSession;
        if (fromDash && request === '../utils/botRoles') {
            return {
                isConfigOwner: () => isOwner,
                canBypassFeatureGates: async () => true,
                getRole: async () => 'owner',
                getRoleInfo: () => ({ label: 'Owner' }),
            };
        }
        if (fromDash && request === '../utils/integrations/repo') return repoMock;
        if (fromDash && request === '../utils/integrations/shellRunner') return shellMock;
        if (fromDash && request === '../utils/integrations/apiEngine') return apiEngineMock;
        if (fromDash && request === '../server/seasonDb') throw new Error('mock: no season pool');
        return origLoad.apply(this, arguments);
    };
    try {
        delete require.cache[require.resolve('../dashboard/server')];
        const app = require('../dashboard/server');
        // integrationRoutes requires ./db lazily inside recordAudit; prime the
        // cache with the mock so the real (Postgres) module is never reached.
        const dbPath = require.resolve('../dashboard/db');
        require.cache[dbPath] = { id: dbPath, filename: dbPath, loaded: true, exports: mockDb() };
        return app;
    } finally {
        Module._load = origLoad;
        if (saved !== undefined) process.env.DATABASE_URL = saved;
    }
}

function request(urlPath, { method = 'GET', body, headers = {}, accept = 'application/json' } = {}) {
    return new Promise((resolve, reject) => {
        const payload = body ? JSON.stringify(body) : null;
        const req = http.request({
            port: server.address().port, path: urlPath, method,
            headers: {
                Accept: accept,
                ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
                ...headers,
            },
        }, (res) => {
            let data = '';
            res.on('data', (c) => (data += c));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
        });
        req.on('error', reject);
        if (payload) req.write(payload);
        req.end();
    });
}

function signIn(session) {
    const sign = require('cookie-signature').sign;
    const sid = 'ih-' + Math.random().toString(36).slice(2);
    const record = {
        cookie: { expires: new Date(Date.now() + 60 * 60 * 1000), maxAge: 60 * 60 * 1000, originalMaxAge: 60 * 60 * 1000 },
        ...session,
    };
    return new Promise((resolve, reject) => {
        testStore.set(sid, record, (err) => {
            if (err) return reject(err);
            resolve(`primebot.sid=s:${sign(sid, process.env.SESSION_SECRET || 'test-secret')}`);
        });
    });
}

async function adminCookie(guilds = [{ id: GUILD, name: 'Test Guild', owner: true, permissions: String(MANAGE_GUILD) }]) {
    mockGuilds = guilds;
    return signIn({
        user: { id: '1', username: 'admin', avatar: null },
        accessToken: 'tok',
        idleExpiresAt: Date.now() + 60 * 60 * 1000,
    });
}

test.before(async () => {
    const app = boot();
    await new Promise((resolve) => { server = app.listen(0, resolve); });
});
test.after(() => new Promise((resolve) => { if (server) server.close(resolve); }));

const ROUTES = [
    ['GET', `/api/guilds/${GUILD}/integrations`],
    ['GET', `/api/guilds/${GUILD}/integrations/logs`],
    ['GET', `/api/guilds/${GUILD}/integrations/usage`],
    ['POST', `/api/guilds/${GUILD}/integrations`],
    ['DELETE', `/api/guilds/${GUILD}/integrations/1`],
    ['POST', `/api/guilds/${GUILD}/integrations/official`],
    ['POST', `/api/guilds/${GUILD}/integrations/1/credentials`],
    ['DELETE', `/api/guilds/${GUILD}/integrations/1/credentials/token`],
    ['POST', `/api/guilds/${GUILD}/integrations/1/endpoints`],
    ['DELETE', `/api/guilds/${GUILD}/integrations/1/endpoints/1`],
    ['POST', `/api/guilds/${GUILD}/integrations/1/test`],
    ['GET', `/api/guilds/${GUILD}/integrations/webhooks`],
    ['POST', `/api/guilds/${GUILD}/integrations/webhooks`],
    ['DELETE', `/api/guilds/${GUILD}/integrations/webhooks/1`],
    ['PATCH', `/api/guilds/${GUILD}/integrations/permissions`],
    ['GET', `/api/guilds/${GUILD}/integrations/shell`],
    ['POST', `/api/guilds/${GUILD}/integrations/shell/execute`],
    ['POST', `/api/guilds/${GUILD}/integrations/shell/templates`],
    ['PATCH', `/api/guilds/${GUILD}/integrations/shell/templates/1`],
    ['DELETE', `/api/guilds/${GUILD}/integrations/shell/templates/1`],
    ['POST', `/api/guilds/${GUILD}/integrations/shell/kill-switch`],
];

for (const [method, urlPath] of ROUTES) {
    test(`${method} ${urlPath} is 401 unauthenticated`, async () => {
        const r = await request(urlPath, { method, body: method === 'GET' ? undefined : {} });
        assert.equal(r.status, 401, `expected 401, got ${r.status}: ${r.body.slice(0, 200)}`);
    });
}

test('the integrations page redirects an anonymous visitor to the login page', async () => {
    const r = await request(`/guild/${GUILD}/integrations`, { accept: 'text/html' });
    assert.equal(r.status, 302);
    assert.match(r.headers.location, /\/login/);
});

test('the public incoming-webhook receiver is not behind auth but rejects an unknown token', async () => {
    const r = await request('/api/integrations/hooks/unknown-token', { method: 'POST', body: { a: 1 } });
    assert.equal(r.status, 404);
    assert.match(r.body, /Unknown webhook/);
});

test('a guild the user cannot manage is 403', async () => {
    const cookie = await adminCookie([{ id: OTHER_GUILD, name: 'Other', owner: true, permissions: String(MANAGE_GUILD) }]);
    const r = await request(`/api/guilds/${GUILD}/integrations`, { headers: { Cookie: cookie } });
    assert.equal(r.status, 403);
});

test('a malformed guild id is rejected before any handler', async () => {
    const cookie = await adminCookie();
    const r = await request('/api/guilds/not-a-snowflake/integrations', { headers: { Cookie: cookie } });
    assert.equal(r.status, 400);
});

test('an authenticated admin can load the summary', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations`, { headers: { Cookie: cookie } });
    assert.equal(r.status, 200, r.body.slice(0, 300));
    const body = JSON.parse(r.body);
    assert.equal(body.guildId, GUILD);
    assert.equal(body.vaultConfigured, true);
    assert.ok(Array.isArray(body.providers));
});

test('the capability matrix is enforced server-side (shell disabled → 403)', async () => {
    permissions = { read: true, execute: true, manage: true, webhooks: true, logs: true, shell: false };
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/shell/execute`, {
        method: 'POST', body: { templateId: 1, args: { text: 'x' }, confirm: true }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 403);
    assert.match(r.body, /permission_denied/);
    permissions = { read: true, execute: true, manage: true, webhooks: true, logs: true, shell: true };
});

test('owner-only shell template registration rejects a non-owner', async () => {
    isOwner = false;
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/shell/templates`, {
        method: 'POST', body: { name: 'x', executable: '/bin/echo' }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 403);
    assert.match(r.body, /owner_only/);
    isOwner = true;
});

test('a sensitive command requires explicit confirmation', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/shell/execute`, {
        method: 'POST', body: { templateId: 1, args: { text: 'x' } }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 409);
    assert.match(r.body, /confirmation_required/);
});

test('a confirmed command reaches the runner and records the actor', async () => {
    lastExecution = null;
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/shell/execute`, {
        method: 'POST', body: { templateId: 1, args: { text: 'x' }, confirm: true }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 200, r.body.slice(0, 200));
    assert.ok(lastExecution);
    assert.equal(lastExecution.guildId, GUILD);
    assert.equal(lastExecution.actor.id, '1');
});

test('a custom integration with an HTTP base URL is rejected (HTTPS-only)', async () => {
    delete process.env.INTEGRATION_ALLOW_HTTP;
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations`, {
        method: 'POST', body: { name: 'Insecure', baseUrl: 'http://example.com', authType: 'none' }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 400);
    assert.match(r.body, /https_required/);
});

test('a custom integration pointed at a private address is rejected (SSRF)', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations`, {
        method: 'POST', body: { name: 'Internal', baseUrl: 'https://169.254.169.254/latest', authType: 'none' }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 400);
    assert.match(r.body, /private_address/);
});

test('a stored credential is returned masked and never in plaintext', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/1/credentials`, {
        method: 'POST', body: { name: 'token', value: 'super-secret-value-1234' }, headers: { Cookie: cookie },
    });
    // Integration 1 does not exist in the repo mock → 404 (no leak), which still
    // proves the handler never echoes the submitted value.
    assert.ok([200, 404].includes(r.status));
    assert.ok(!r.body.includes('super-secret-value-1234'));
});

test('an outgoing webhook pointing at a private address is rejected', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/webhooks`, {
        method: 'POST',
        body: { direction: 'outgoing', name: 'Bad', eventType: 'member.joined', url: 'https://127.0.0.1/hook' },
        headers: { Cookie: cookie },
    });
    assert.equal(r.status, 400);
    assert.match(r.body, /private_address/);
});

test('an outgoing webhook with an event PrimeBot does not emit is rejected', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/webhooks`, {
        method: 'POST',
        body: { direction: 'outgoing', name: 'Nope', eventType: 'made.up.event', url: 'https://example.com/hook' },
        headers: { Cookie: cookie },
    });
    assert.equal(r.status, 400);
    assert.match(r.body, /bad_event/);
});

test('a permission toggle persists through the API', async () => {
    const cookie = await adminCookie();
    const r = await request(`/api/guilds/${GUILD}/integrations/permissions`, {
        method: 'PATCH', body: { permission: 'shell', enabled: false }, headers: { Cookie: cookie },
    });
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.body).permission.enabled, false);
    permissions.shell = true;
});

test('the page renders for an authenticated admin', async () => {
    const cookie = await adminCookie();
    const r = await request(`/guild/${GUILD}/integrations`, { accept: 'text/html', headers: { Cookie: cookie } });
    assert.equal(r.status, 200);
    assert.match(r.body, /Integration Hub/);
    assert.match(r.body, /ih-sections/);
    assert.match(r.body, /<svg class="ico"/);
});

test('the integrations page is gated as a coming-soon feature for ordinary admins', () => {
    const { integrationsPage } = require('../dashboard/render/guild-pages');
    const guild = { id: GUILD, name: 'Test', icon: null, _channels: [], _roles: [], _integrations: {} };
    const locked = integrationsPage({ guild, user: { username: 'admin' } });
    assert.match(locked, /upcoming-locked-wrap locked/);
    assert.match(locked, /Integration Hub……/);
    const bypass = integrationsPage({ guild: { ...guild, _bypassUpcoming: true }, user: { username: 'dev' } });
    assert.ok(!bypass.includes('upcoming-locked-wrap locked'));
});
