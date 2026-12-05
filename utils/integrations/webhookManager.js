const crypto = require('crypto');
const repo = require('./repo');
const vault = require('./vault');
const { safeRequest, SsrfError } = require('./safeHttp');
const {
    SIGNATURE_HEADER,
    SIGNATURE_TIMESTAMP_HEADER,
    DEFAULT_OUTGOING_TEMPLATE,
    getLimits,
} = require('../../shared/integrationConstants');

/**
 * Webhook manager.
 *
 * Outgoing: PrimeBot events are claimed in `integration_events` (UNIQUE
 * dedupe_key) BEFORE any HTTP call, so two shard nodes can never deliver the
 * same event twice. Delivery retries are bounded and recorded.
 *
 * Incoming: a public endpoint keyed by an unguessable token. When a signing
 * secret is configured the request must carry a valid HMAC-SHA256 signature
 * over `<timestamp>.<raw body>` within a freshness window; the comparison is
 * constant-time.
 */

const MAX_RETRIES = () => Math.min(getLimits().maxRetries, 5);
const RETRY_BASE_MS = 500;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function signPayload(secret, timestamp, rawBody) {
    return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

function timingSafeEqualHex(a, b) {
    const bufA = Buffer.from(String(a || ''), 'utf8');
    const bufB = Buffer.from(String(b || ''), 'utf8');
    if (bufA.length !== bufB.length || bufA.length === 0) return false;
    try {
        return crypto.timingSafeEqual(bufA, bufB);
    } catch {
        return false;
    }
}

/** Replace `{event}`, `{guildId}`, `{timestamp}` and `{payload.path.to.value}`. */
function renderTemplate(template, ctx) {
    const walk = (value) => {
        if (typeof value === 'string') {
            if (value === '{payload}') return ctx.payload;
            return value.replace(/\{([a-zA-Z0-9_.]+)\}/g, (match, expr) => {
                if (expr === 'event') return ctx.event;
                if (expr === 'guildId') return ctx.guildId;
                if (expr === 'timestamp') return ctx.timestamp;
                if (expr.startsWith('payload.')) {
                    const path = expr.slice('payload.'.length).split('.');
                    let cur = ctx.payload;
                    for (const key of path) {
                        if (cur == null || typeof cur !== 'object') return '';
                        cur = cur[key];
                    }
                    return cur == null ? '' : String(cur);
                }
                return match;
            });
        }
        if (Array.isArray(value)) return value.map(walk);
        if (value && typeof value === 'object') {
            const out = {};
            for (const [k, v] of Object.entries(value)) out[k] = walk(v);
            return out;
        }
        return value;
    };
    return walk(template && Object.keys(template).length ? template : DEFAULT_OUTGOING_TEMPLATE);
}

/**
 * Deliver one event to every enabled outgoing webhook for that guild/type.
 *
 * @returns {Promise<{dispatched:number, duplicates:number, results:object[]}>}
 */
async function dispatchEvent({ guildId, eventType, payload = {}, dedupeKey = null, _test = {} }) {
    const limits = getLimits();
    const key = dedupeKey || `${guildId}:${eventType}:${crypto.randomUUID()}`;
    let hooks = [];
    try {
        hooks = await repo.listEnabledOutgoing(guildId, eventType);
    } catch (err) {
        console.error('[INTEGRATIONS] webhook lookup failed:', err.message);
        return { dispatched: 0, duplicates: 0, results: [], error: 'lookup_failed' };
    }
    if (!hooks.length) {
        // Still record the event so the dashboard history shows it happened,
        // but there is nothing to deliver.
        const claim = await repo.claimEvent({
            guildId, direction: 'outgoing', eventType, dedupeKey: `${key}:none`, payload,
        }).catch(() => null);
        if (claim) await repo.markEvent(claim.id, 'no_targets');
        return { dispatched: 0, duplicates: claim ? 0 : 1, results: [] };
    }

    const results = [];
    let dispatched = 0;
    let duplicates = 0;

    for (const hook of hooks) {
        const claim = await repo.claimEvent({
            guildId, direction: 'outgoing', eventType, webhookId: hook.id,
            dedupeKey: `${key}:${hook.id}`, payload,
        }).catch((err) => {
            console.error('[INTEGRATIONS] event claim failed:', err.message);
            return null;
        });
        if (!claim) { duplicates += 1; continue; }

        const timestamp = String(Math.floor(Date.now() / 1000));
        const bodyObject = renderTemplate(hook.template, {
            event: eventType, guildId: String(guildId), timestamp, payload,
        });
        const rawBody = JSON.stringify(bodyObject);
        if (Buffer.byteLength(rawBody, 'utf8') > limits.maxWebhookPayloadBytes) {
            await repo.markEvent(claim.id, 'failed', { error: 'payload_too_large' });
            results.push({ webhookId: hook.id, ok: false, reason: 'payload_too_large' });
            continue;
        }

        const headers = {
            'content-type': 'application/json',
            'user-agent': 'PrimeBot-IntegrationHub/1.0',
            [SIGNATURE_TIMESTAMP_HEADER]: timestamp,
            ...(hook.headers || {}),
        };

        // Sign with the webhook's stored secret when one exists.
        let secret = null;
        const row = await repo.getWebhookRow(guildId, hook.id).catch(() => null);
        if (row && row.secret_ciphertext) {
            try {
                secret = vault.decryptSecret(row.secret_ciphertext, { guildId, name: `webhook:${hook.id}` });
                headers[SIGNATURE_HEADER] = `sha256=${signPayload(secret, timestamp, rawBody)}`;
            } catch (err) {
                await repo.markEvent(claim.id, 'failed', { error: 'signing_secret_unavailable' });
                results.push({ webhookId: hook.id, ok: false, reason: 'signing_secret_unavailable' });
                continue;
            }
        }

        let attempt = 0;
        let lastError = null;
        let delivered = false;
        while (attempt < MAX_RETRIES()) {
            attempt += 1;
            try {
                const res = await safeRequest({
                    url: hook.url,
                    method: 'POST',
                    headers,
                    body: rawBody,
                    timeoutMs: limits.defaultTimeoutMs,
                    maxBytes: 64 * 1024,
                    maxRedirects: 0,
                    _lookup: _test.lookup,
                    _transport: _test.transport,
                });
                if (res.status >= 200 && res.status < 300) {
                    delivered = true;
                    break;
                }
                lastError = `HTTP ${res.status}`;
                // 4xx (except 429) will never succeed on retry.
                if (res.status < 500 && res.status !== 429) break;
            } catch (err) {
                lastError = err instanceof SsrfError ? err.code : (err.message || 'request_failed');
                // A blocked destination is a permanent failure.
                if (err instanceof SsrfError && !['timeout', 'network'].includes(err.code)) break;
            }
            if (attempt < MAX_RETRIES()) await sleep(RETRY_BASE_MS * 2 ** (attempt - 1));
        }

        await repo.markEvent(claim.id, delivered ? 'sent' : 'failed', { attempts: attempt, error: delivered ? null : lastError });
        await repo.bumpUsage(guildId, { deliveries: 1, errors: delivered ? 0 : 1 }).catch(() => {});
        await repo.addLog(guildId, {
            kind: 'webhook', level: delivered ? 'info' : 'error',
            message: `Outgoing webhook "${hook.name}" ${delivered ? 'delivered' : 'failed'} (${eventType})`,
            detail: { webhookId: hook.id, attempts: attempt, error: delivered ? null : lastError },
        });
        if (delivered) dispatched += 1;
        results.push({ webhookId: hook.id, ok: delivered, attempts: attempt, error: delivered ? null : lastError });
    }

    return { dispatched, duplicates, results };
}

/**
 * Validate and record an incoming webhook delivery.
 *
 * @param {object} opts
 * @param {string} opts.token      from the URL path
 * @param {string} opts.rawBody    exact bytes received (string)
 * @param {object} opts.headers    lower-cased header map
 * @param {Function} [opts.sendDiscordMessage]  (channelId, payload) => Promise
 */
async function receiveIncoming({ token, rawBody, headers = {}, sendDiscordMessage = null }) {
    const limits = getLimits();
    const row = await repo.getWebhookByToken(token).catch((err) => {
        console.error('[INTEGRATIONS] incoming webhook lookup failed:', err.message);
        return null;
    });
    if (!row || row.enabled !== true) {
        return { ok: false, status: 404, error: 'Unknown webhook.' };
    }
    const body = String(rawBody || '');
    if (Buffer.byteLength(body, 'utf8') > limits.maxWebhookPayloadBytes) {
        return { ok: false, status: 413, error: 'Payload too large.' };
    }

    const lowerHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) lowerHeaders[String(k).toLowerCase()] = v;

    if (row.secret_ciphertext) {
        let secret;
        try {
            secret = vault.decryptSecret(row.secret_ciphertext, { guildId: row.guild_id, name: `webhook:${row.id}` });
        } catch {
            return { ok: false, status: 500, error: 'Webhook signing secret is unavailable.' };
        }
        const timestamp = String(lowerHeaders[SIGNATURE_TIMESTAMP_HEADER] || '');
        const provided = String(lowerHeaders[SIGNATURE_HEADER] || '').replace(/^sha256=/, '');
        const ts = parseInt(timestamp, 10);
        if (!Number.isInteger(ts) || Math.abs(Date.now() / 1000 - ts) > 300) {
            return { ok: false, status: 401, error: 'Missing or stale signature timestamp.' };
        }
        const expected = signPayload(secret, timestamp, body);
        if (!timingSafeEqualHex(provided, expected)) {
            return { ok: false, status: 401, error: 'Invalid signature.' };
        }
    }

    let payload = null;
    try { payload = JSON.parse(body); } catch { payload = { raw: body.slice(0, 10000) }; }

    const digest = crypto.createHash('sha256').update(body).digest('hex').slice(0, 32);
    const claim = await repo.claimEvent({
        guildId: row.guild_id,
        direction: 'incoming',
        eventType: row.event_type || 'incoming.webhook',
        webhookId: row.id,
        dedupeKey: `in:${row.id}:${digest}`,
        payload,
    }).catch((err) => {
        console.error('[INTEGRATIONS] incoming event claim failed:', err.message);
        return null;
    });
    if (!claim) {
        // A replay of the exact same payload — acknowledge but do not act twice.
        return { ok: true, status: 200, duplicate: true };
    }

    await repo.bumpUsage(row.guild_id, { deliveries: 1 }).catch(() => {});
    await repo.addLog(row.guild_id, {
        kind: 'webhook', level: 'info',
        message: `Incoming webhook "${row.name}" received`,
        detail: { webhookId: row.id, eventType: row.event_type },
    });

    if (row.action === 'discord_message' && row.channel_id && typeof sendDiscordMessage === 'function') {
        try {
            const content = typeof payload === 'object'
                ? '```json\n' + JSON.stringify(payload, null, 2).slice(0, 1800) + '\n```'
                : String(payload).slice(0, 1900);
            await sendDiscordMessage(row.channel_id, {
                content: content.slice(0, 1990),
                allowed_mentions: { parse: [] },
            });
            await repo.markEvent(claim.id, 'sent');
        } catch (err) {
            await repo.markEvent(claim.id, 'failed', { error: 'discord_post_failed' });
            return { ok: false, status: 502, error: 'The event was received but could not be posted to Discord.' };
        }
    } else {
        await repo.markEvent(claim.id, 'received');
    }

    return { ok: true, status: 200, eventId: Number(claim.id) };
}

module.exports = {
    dispatchEvent,
    receiveIncoming,
    renderTemplate,
    signPayload,
    timingSafeEqualHex,
};
