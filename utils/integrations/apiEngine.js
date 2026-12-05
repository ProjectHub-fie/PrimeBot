const repo = require('./repo');
const vault = require('./vault');
const { safeRequest, SsrfError } = require('./safeHttp');
const { buildAuthHeaders, ValidationError, normalizeEndpoint } = require('./validators');
const { getProvider } = require('./providers');
const { getLimits } = require('../../shared/integrationConstants');

/**
 * The API execution engine.
 *
 * Responsibilities:
 *   • assemble the URL, headers and body from an integration + endpoint
 *   • decrypt credentials in memory only (never return them)
 *   • enforce the per-guild distributed rate limit and concurrency ceiling
 *   • run the request through the SSRF-safe client with a timeout and a size cap
 *   • record a log line and usage counters
 *
 * Errors are normalised to `{ ok:false, error, reason }` — never a raw stack
 * and never a credential value.
 */

const SHOWN_RESPONSE_HEADERS = new Set([
    'content-type', 'content-length', 'date', 'server', 'retry-after',
    'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset',
]);

// In-memory per-guild in-flight counter. The cross-node budget is the
// DB-backed rate limit; this only protects a single process from opening an
// unbounded number of sockets at once.
const inFlight = new Map();

function concurrencyFor(guildId) {
    return inFlight.get(String(guildId)) || 0;
}

function acquireSlot(guildId, max) {
    const key = String(guildId);
    const current = inFlight.get(key) || 0;
    if (current >= max) return false;
    inFlight.set(key, current + 1);
    return true;
}

function releaseSlot(guildId) {
    const key = String(guildId);
    const current = inFlight.get(key) || 0;
    if (current <= 1) inFlight.delete(key);
    else inFlight.set(key, current - 1);
}

function substitute(template, args) {
    return String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (match, key) => {
        if (args[key] == null || args[key] === '') {
            throw new ValidationError(`Missing value for "${key}".`, 'missing_arg', key);
        }
        return encodeURIComponent(String(args[key]));
    });
}

function buildUrl(baseUrl, path, query, args) {
    const base = String(baseUrl || '').trim();
    if (!base) {
        throw new ValidationError('Set a base URL for this integration before running a request.', 'missing_base_url', 'baseUrl');
    }
    const baseClean = base.replace(/\/+$/, '');
    const pathClean = String(path || '').replace(/^\/+/, '');
    const substitutedPath = pathClean ? `/${substitute(pathClean, args)}` : '';
    const url = new URL(`${baseClean}${substitutedPath}`);
    for (const [key, value] of Object.entries(query || {})) {
        if (value == null || value === '') continue;
        // An OPTIONAL argument that was not supplied omits the whole parameter
        // (a provider action's optional `state`/`maxResults`), rather than
        // failing the request.
        const placeholder = /^\{([a-zA-Z0-9_]+)\}$/.exec(String(value));
        if (placeholder && (args[placeholder[1]] == null || args[placeholder[1]] === '')) continue;
        url.searchParams.set(key, substitute(String(value), args));
    }
    return url.href;
}

/** Render a provider action's JSON body template with the validated args. */
function renderBodyTemplate(template, args) {
    const walk = (value) => {
        if (typeof value === 'string') {
            const whole = /^\{([a-zA-Z0-9_]+)\}$/.exec(value);
            if (whole) return args[whole[1]] == null ? undefined : args[whole[1]];
            return value.replace(/\{([a-zA-Z0-9_]+)\}/g, (m, key) => (args[key] == null ? '' : String(args[key])));
        }
        if (Array.isArray(value)) return value.map(walk);
        if (value && typeof value === 'object') {
            const out = {};
            for (const [k, v] of Object.entries(value)) {
                const rendered = walk(v);
                if (rendered !== undefined) out[k] = rendered;
            }
            return out;
        }
        return value;
    };
    return walk(template);
}

function pickHeaders(headers) {
    const out = {};
    for (const [name, value] of Object.entries(headers || {})) {
        if (SHOWN_RESPONSE_HEADERS.has(name.toLowerCase())) out[name.toLowerCase()] = String(value);
    }
    return out;
}

/** Load and decrypt the credentials an integration needs (server-side only). */
async function loadSecrets(guildId, integration) {
    const names = new Set(['token', 'apiKey', 'apiKeyHeader', 'username', 'password', 'headers']);
    const provider = integration.provider ? getProvider(integration.provider) : null;
    if (provider) {
        for (const field of provider.credentialFields) names.add(field.name);
    }
    const secrets = {};
    for (const name of names) {
        let envelope = null;
        try {
            envelope = await repo.getCredentialRow(guildId, integration.id, name);
        } catch (err) {
            console.error('[INTEGRATIONS] credential read failed:', err.message);
        }
        if (!envelope) continue;
        try {
            const plaintext = vault.decryptSecret(envelope, { guildId, integrationId: integration.id, name });
            if (name === 'headers') {
                try { secrets.headers = JSON.parse(plaintext); } catch { /* ignore malformed */ }
            } else {
                secrets[name] = plaintext;
            }
        } catch (err) {
            console.error(`[INTEGRATIONS] could not decrypt "${name}":`, err.code || err.message);
        }
    }
    return secrets;
}

function resolveAuthType(integration, endpoint) {
    if (endpoint && endpoint.authType && endpoint.authType !== 'inherit') return endpoint.authType;
    const provider = integration.provider ? getProvider(integration.provider) : null;
    if (provider) return provider.authType;
    return (integration.config && integration.config.authType) || 'none';
}

async function buildRequest(guildId, integration, endpoint, args = {}) {
    const provider = integration.provider ? getProvider(integration.provider) : null;
    const baseUrl = integration.baseUrl || (provider && provider.baseUrl) || '';
    const secrets = await loadSecrets(guildId, integration);
    const authType = resolveAuthType(integration, endpoint);

    const headers = {
        ...(provider && provider.defaultHeaders ? provider.defaultHeaders : {}),
        ...(endpoint.headers || {}),
    };
    let auth = {};
    try {
        if (provider && provider.id === 'uptime-kuma' && secrets.username && secrets.password) {
            auth = buildAuthHeaders('basic', secrets);
        } else if (provider && provider.id === 'youtube' && secrets.apiKey) {
            auth = { [provider.apiKeyHeader || 'X-Goog-Api-Key']: secrets.apiKey };
        } else {
            auth = buildAuthHeaders(authType, secrets);
        }
    } catch (err) {
        if (err instanceof ValidationError) throw err;
        throw new ValidationError('The stored credentials could not be used for this request.', 'auth_failed');
    }

    const url = buildUrl(baseUrl, endpoint.path, endpoint.query, args);
    const method = endpoint.method || 'GET';
    const body = method === 'GET' || method === 'HEAD' ? null : (endpoint.body || null);
    return {
        url,
        method,
        headers: { ...headers, ...auth },
        body,
        expectedFormat: endpoint.expectedFormat || 'json',
        timeoutMs: endpoint.timeoutMs || getLimits().defaultTimeoutMs,
    };
}

function summarize(res, expectedFormat) {
    let json = null;
    if (expectedFormat === 'json') {
        try { json = JSON.parse(res.body); } catch { /* not JSON */ }
    }
    return {
        status: res.status,
        ok: res.status >= 200 && res.status < 300,
        truncated: Boolean(res.truncated),
        headers: pickHeaders(res.headers),
        body: res.body.length > 20000 ? `${res.body.slice(0, 20000)}\n…` : res.body,
        json,
    };
}

/**
 * Execute a request against a saved integration.
 *
 * @param {object} opts
 * @param {string} opts.guildId
 * @param {object} opts.integration  row from repo.listIntegrations
 * @param {object} opts.endpoint     normalized endpoint (or provider action)
 * @param {object} [opts.args]
 * @param {object} [opts.actor]      { id, name } for the audit log
 * @param {boolean} [opts.dryRun]    build + validate only (no network)
 * @param {object} [opts._test]      transport seams for tests
 */
async function executeRequest({ guildId, integration, endpoint, args = {}, actor = null, dryRun = false, _test = {} }) {
    const limits = getLimits();
    const started = Date.now();

    let request;
    try {
        request = await buildRequest(guildId, integration, endpoint, args);
    } catch (err) {
        await repo.addLog(guildId, {
            integrationId: integration.id, kind: 'request', level: 'error',
            message: `Request not sent: ${err.message}`,
            detail: { code: err.code || 'build_failed' },
        });
        return { ok: false, reason: err.code || 'build_failed', error: err.message, durationMs: Date.now() - started };
    }

    if (dryRun) {
        return { ok: true, dryRun: true, request: { url: request.url, method: request.method }, durationMs: Date.now() - started };
    }

    const rate = await repo.consumeRateLimit(guildId, 'api', limits.rateLimitPerMinute, 60).catch(() => ({ allowed: true }));
    if (!rate.allowed) {
        await repo.bumpUsage(guildId, { errors: 1 });
        return {
            ok: false, reason: 'rate_limited',
            error: `Rate limit reached (${rate.limit} requests per minute). Try again shortly.`,
            retryAt: rate.resetAt, durationMs: Date.now() - started,
        };
    }

    if (!acquireSlot(guildId, limits.concurrentPerGuild)) {
        return {
            ok: false, reason: 'concurrency_limited',
            error: `Too many requests in flight (max ${limits.concurrentPerGuild}). Try again in a moment.`,
            durationMs: Date.now() - started,
        };
    }

    try {
        const res = await safeRequest({
            url: request.url,
            method: request.method,
            headers: request.headers,
            body: request.body,
            timeoutMs: request.timeoutMs,
            maxBytes: limits.maxResponseBytes,
            _lookup: _test.lookup,
            _transport: _test.transport,
        });
        const durationMs = Date.now() - started;
        const summary = summarize(res, request.expectedFormat);
        await repo.bumpUsage(guildId, { requests: 1, errors: summary.ok ? 0 : 1 });
        await repo.addLog(guildId, {
            integrationId: integration.id, kind: 'request', level: summary.ok ? 'info' : 'warn',
            message: `${request.method} ${request.url} → ${summary.status}`,
            detail: { status: summary.status, durationMs, actorId: actor && actor.id, truncated: summary.truncated },
        });
        return { ...summary, durationMs, reason: summary.ok ? null : 'http_error' };
    } catch (err) {
        const durationMs = Date.now() - started;
        const reason = err instanceof SsrfError ? err.code : 'request_failed';
        await repo.bumpUsage(guildId, { requests: 1, errors: 1 });
        await repo.addLog(guildId, {
            integrationId: integration.id, kind: 'request', level: 'error',
            message: `Request failed: ${err.message}`,
            detail: { reason, durationMs, actorId: actor && actor.id },
        });
        return { ok: false, reason, error: err.message, durationMs };
    } finally {
        releaseSlot(guildId);
    }
}

/** Execute a provider action by key (official integrations). */
async function executeProviderAction({ guildId, integration, actionKey, args = {}, actor = null, _test = {} }) {
    const provider = integration.provider ? getProvider(integration.provider) : null;
    if (!provider) {
        return { ok: false, reason: 'unknown_provider', error: 'This integration has no official provider adapter.' };
    }
    const action = provider.actions.find((a) => a.key === actionKey);
    if (!action) {
        return { ok: false, reason: 'unknown_action', error: 'Unknown action for this provider.' };
    }
    const endpoint = normalizeEndpoint({
        name: action.label,
        method: action.method,
        path: action.path,
        headers: {},
        query: { ...(action.query || {}) },
        body: action.bodyTemplate ? JSON.stringify(renderBodyTemplate(action.bodyTemplate, args)) : (action.body || null),
        authType: 'inherit',
        expectedFormat: action.expectedFormat || 'json',
    }, { limits: getLimits() });
    return executeRequest({ guildId, integration, endpoint, args, actor, _test });
}

/** Validate credentials by calling the provider's documented test endpoint. */
async function testConnection({ guildId, integration, _test = {} }) {
    const provider = integration.provider ? getProvider(integration.provider) : null;
    if (!provider) return { ok: false, reason: 'unknown_provider', error: 'Not an official provider integration.' };
    const endpoint = normalizeEndpoint({
        name: 'Connection test',
        method: provider.test.method,
        path: provider.test.path,
        headers: {},
        query: { ...(provider.test.query || {}) },
        authType: 'inherit',
        expectedFormat: 'json',
    }, { limits: getLimits() });
    return executeRequest({ guildId, integration, endpoint, args: {}, actor: { id: 'system', name: 'Connection test' }, _test });
}

/** Run an ad-hoc request that is not saved (the dashboard "Test request" form). */
async function testAdHoc({ guildId, integration, endpointInput, args = {}, actor = null, _test = {} }) {
    let endpoint;
    try {
        endpoint = normalizeEndpoint(endpointInput, { limits: getLimits() });
    } catch (err) {
        return { ok: false, reason: err.code || 'invalid', error: err.message };
    }
    return executeRequest({ guildId, integration, endpoint, args, actor, _test });
}

module.exports = {
    executeRequest,
    executeProviderAction,
    testConnection,
    testAdHoc,
    buildRequest,
    buildUrl,
    renderBodyTemplate,
    loadSecrets,
    concurrencyFor,
};
