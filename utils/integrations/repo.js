const { integrationPool, ensureIntegrationTables } = require('../../server/integrationDb');
const { DEFAULT_PERMISSIONS } = require('../../shared/integrationConstants');

/**
 * Data access for the Integration Hub.
 *
 * Every guild-scoped function takes `guildId` and includes it in the WHERE
 * clause — a caller can never read or mutate another guild's integration by
 * passing a different id. Credential reads JOIN through `integrations` so the
 * guild check happens in the database, not in JavaScript.
 *
 * Every function awaits `ensureIntegrationTables()` first. That is memoized per
 * process (server/schemaBootstrap.js), so it costs nothing after the first call.
 */

function mapIntegration(row) {
    if (!row) return null;
    return {
        id: Number(row.id),
        guildId: row.guild_id == null ? null : String(row.guild_id),
        kind: row.kind,
        provider: row.provider || null,
        name: row.name,
        baseUrl: row.base_url || '',
        enabled: row.enabled === true,
        config: row.config && typeof row.config === 'object' ? row.config : {},
        createdBy: row.created_by || null,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    };
}

function mapEndpoint(row) {
    if (!row) return null;
    return {
        id: Number(row.id),
        integrationId: Number(row.integration_id),
        guildId: row.guild_id == null ? null : String(row.guild_id),
        name: row.name,
        method: row.method,
        path: row.path || '',
        headers: row.headers && typeof row.headers === 'object' ? row.headers : {},
        query: row.query && typeof row.query === 'object' ? row.query : {},
        body: row.body || '',
        authType: row.auth_type || 'inherit',
        timeoutMs: row.timeout_ms == null ? null : Number(row.timeout_ms),
        expectedFormat: row.expected_format || 'json',
        enabled: row.enabled === true,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    };
}

function mapWebhook(row) {
    if (!row) return null;
    return {
        id: Number(row.id),
        guildId: String(row.guild_id),
        integrationId: row.integration_id == null ? null : Number(row.integration_id),
        direction: row.direction,
        name: row.name,
        eventType: row.event_type || null,
        url: row.url || '',
        token: row.token || null,
        mask: row.mask || null,
        hasSecret: Boolean(row.secret_ciphertext),
        headers: row.headers && typeof row.headers === 'object' ? row.headers : {},
        template: row.template && typeof row.template === 'object' ? row.template : {},
        action: row.action || 'store',
        channelId: row.channel_id || null,
        enabled: row.enabled === true,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    };
}

// ── Integrations ────────────────────────────────────────────────────────────

async function listIntegrations(guildId, { kind = null } = {}) {
    await ensureIntegrationTables();
    const params = [String(guildId)];
    let sql = `SELECT * FROM integrations WHERE guild_id = $1`;
    if (kind) { params.push(String(kind)); sql += ` AND kind = $2`; }
    sql += ` ORDER BY created_at DESC`;
    const res = await integrationPool.query(sql, params);
    return res.rows.map(mapIntegration);
}

async function getIntegration(guildId, id) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integrations WHERE guild_id = $1 AND id = $2`,
        [String(guildId), Number(id)]
    );
    return mapIntegration(res.rows[0]);
}

async function countIntegrations(guildId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT COUNT(*)::int AS n FROM integrations WHERE guild_id = $1`,
        [String(guildId)]
    );
    return res.rows[0] ? Number(res.rows[0].n) : 0;
}

async function createIntegration(guildId, { kind = 'custom', provider = null, name, baseUrl = '', config = {}, createdBy = null } = {}) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integrations (guild_id, kind, provider, name, base_url, config, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [String(guildId), kind, provider, name, baseUrl, JSON.stringify(config), createdBy]
    );
    return mapIntegration(res.rows[0]);
}

async function updateIntegration(guildId, id, patch = {}) {
    await ensureIntegrationTables();
    const sets = [];
    const params = [String(guildId), Number(id)];
    const add = (column, value) => {
        params.push(value);
        sets.push(`${column} = $${params.length}`);
    };
    if (patch.name !== undefined) add('name', patch.name);
    if (patch.baseUrl !== undefined) add('base_url', patch.baseUrl);
    if (patch.enabled !== undefined) add('enabled', patch.enabled === true);
    if (patch.config !== undefined) add('config', JSON.stringify(patch.config || {}));
    if (!sets.length) return getIntegration(guildId, id);
    sets.push('updated_at = NOW()');
    const res = await integrationPool.query(
        `UPDATE integrations SET ${sets.join(', ')} WHERE guild_id = $1 AND id = $2 RETURNING *`,
        params
    );
    return mapIntegration(res.rows[0]);
}

async function deleteIntegration(guildId, id) {
    await ensureIntegrationTables();
    const client = await integrationPool.connect();
    try {
        await client.query('BEGIN');
        await client.query(
            `DELETE FROM integration_endpoints WHERE integration_id = $1 AND guild_id = $2`,
            [Number(id), String(guildId)]
        );
        await client.query(
            `DELETE FROM integration_credentials WHERE integration_id = $1 AND guild_id = $2`,
            [Number(id), String(guildId)]
        );
        const res = await client.query(
            `DELETE FROM integrations WHERE guild_id = $1 AND id = $2`,
            [String(guildId), Number(id)]
        );
        await client.query('COMMIT');
        return res.rowCount > 0;
    } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
    } finally {
        client.release();
    }
}

// ── Credentials (ciphertext only) ───────────────────────────────────────────

async function setCredential(guildId, integrationId, name, ciphertext, mask) {
    await ensureIntegrationTables();
    const owner = await integrationPool.query(
        `SELECT id FROM integrations WHERE guild_id = $1 AND id = $2`,
        [String(guildId), Number(integrationId)]
    );
    if (owner.rowCount === 0) return null;
    const res = await integrationPool.query(
        `INSERT INTO integration_credentials (integration_id, guild_id, name, secret_ciphertext, mask)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (integration_id, name) DO UPDATE SET
            secret_ciphertext = EXCLUDED.secret_ciphertext,
            mask = EXCLUDED.mask,
            updated_at = NOW()
         RETURNING id, name, mask, updated_at`,
        [Number(integrationId), String(guildId), String(name), ciphertext, mask]
    );
    return res.rows[0] || null;
}

async function listCredentialMeta(guildId, integrationId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT id, name, mask, updated_at FROM integration_credentials
         WHERE guild_id = $1 AND integration_id = $2 ORDER BY name`,
        [String(guildId), Number(integrationId)]
    );
    return res.rows.map((r) => ({ id: Number(r.id), name: r.name, mask: r.mask, updatedAt: r.updated_at }));
}

/** Server-side only. Never expose the returned envelope to a client. */
async function getCredentialRow(guildId, integrationId, name) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT c.secret_ciphertext FROM integration_credentials c
         JOIN integrations i ON i.id = c.integration_id AND i.guild_id = c.guild_id
         WHERE c.guild_id = $1 AND c.integration_id = $2 AND c.name = $3`,
        [String(guildId), Number(integrationId), String(name)]
    );
    return res.rows[0] ? res.rows[0].secret_ciphertext : null;
}

async function deleteCredential(guildId, integrationId, name) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `DELETE FROM integration_credentials WHERE guild_id = $1 AND integration_id = $2 AND name = $3`,
        [String(guildId), Number(integrationId), String(name)]
    );
    return res.rowCount > 0;
}

// ── Endpoints ───────────────────────────────────────────────────────────────

async function listEndpoints(guildId, integrationId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_endpoints WHERE guild_id = $1 AND integration_id = $2 ORDER BY created_at ASC`,
        [String(guildId), Number(integrationId)]
    );
    return res.rows.map(mapEndpoint);
}

async function getEndpoint(guildId, integrationId, endpointId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_endpoints WHERE guild_id = $1 AND integration_id = $2 AND id = $3`,
        [String(guildId), Number(integrationId), Number(endpointId)]
    );
    return mapEndpoint(res.rows[0]);
}

async function countEndpoints(guildId, integrationId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT COUNT(*)::int AS n FROM integration_endpoints WHERE guild_id = $1 AND integration_id = $2`,
        [String(guildId), Number(integrationId)]
    );
    return res.rows[0] ? Number(res.rows[0].n) : 0;
}

async function createEndpoint(guildId, integrationId, data) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_endpoints
            (integration_id, guild_id, name, method, path, headers, query, body, auth_type, timeout_ms, expected_format, enabled)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
        [
            Number(integrationId), String(guildId), data.name, data.method, data.path,
            JSON.stringify(data.headers || {}), JSON.stringify(data.query || {}),
            data.body, data.authType || 'inherit', data.timeoutMs, data.expectedFormat || 'json',
            data.enabled !== false,
        ]
    );
    return mapEndpoint(res.rows[0]);
}

async function deleteEndpoint(guildId, integrationId, endpointId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `DELETE FROM integration_endpoints WHERE guild_id = $1 AND integration_id = $2 AND id = $3`,
        [String(guildId), Number(integrationId), Number(endpointId)]
    );
    return res.rowCount > 0;
}

// ── Permissions ─────────────────────────────────────────────────────────────

async function getGuildPermissions(guildId) {
    await ensureIntegrationTables();
    const out = { ...DEFAULT_PERMISSIONS };
    try {
        const res = await integrationPool.query(
            `SELECT permission, enabled FROM integration_permissions WHERE guild_id = $1`,
            [String(guildId)]
        );
        for (const row of res.rows) {
            if (Object.prototype.hasOwnProperty.call(out, row.permission)) out[row.permission] = row.enabled === true;
        }
    } catch (err) {
        console.error('[INTEGRATIONS] permission read failed:', err.message);
    }
    return out;
}

async function setGuildPermission(guildId, permission, enabled) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_permissions (guild_id, permission, enabled)
         VALUES ($1,$2,$3)
         ON CONFLICT (guild_id, permission) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = NOW()
         RETURNING permission, enabled`,
        [String(guildId), String(permission), enabled === true]
    );
    return res.rows[0];
}

// ── Webhooks ────────────────────────────────────────────────────────────────

async function listWebhooks(guildId, direction = null) {
    await ensureIntegrationTables();
    const params = [String(guildId)];
    let sql = `SELECT * FROM integration_webhooks WHERE guild_id = $1`;
    if (direction) { params.push(String(direction)); sql += ` AND direction = $2`; }
    sql += ` ORDER BY created_at DESC`;
    const res = await integrationPool.query(sql, params);
    return res.rows.map(mapWebhook);
}

async function getWebhook(guildId, id) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_webhooks WHERE guild_id = $1 AND id = $2`,
        [String(guildId), Number(id)]
    );
    return mapWebhook(res.rows[0]);
}

/** Raw row (includes the encrypted signing secret) — server-side only. */
async function getWebhookRow(guildId, id) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_webhooks WHERE guild_id = $1 AND id = $2`,
        [String(guildId), Number(id)]
    );
    return res.rows[0] || null;
}

/** Public incoming-webhook lookup: token alone identifies the row. */
async function getWebhookByToken(token) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_webhooks WHERE token = $1 AND direction = 'incoming' LIMIT 1`,
        [String(token)]
    );
    return res.rows[0] || null;
}

async function countWebhooks(guildId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT COUNT(*)::int AS n FROM integration_webhooks WHERE guild_id = $1`,
        [String(guildId)]
    );
    return res.rows[0] ? Number(res.rows[0].n) : 0;
}

async function createWebhook(guildId, data) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_webhooks
            (guild_id, integration_id, direction, name, event_type, url, token, secret_ciphertext, mask, headers, template, action, channel_id, enabled)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
        [
            String(guildId), data.integrationId || null, data.direction, data.name,
            data.eventType || null, data.url || null, data.token || null,
            data.secretCiphertext || null, data.mask || null,
            JSON.stringify(data.headers || {}), JSON.stringify(data.template || {}),
            data.action || 'store', data.channelId || null, data.enabled !== false,
        ]
    );
    return mapWebhook(res.rows[0]);
}

async function updateWebhook(guildId, id, patch = {}) {
    await ensureIntegrationTables();
    const sets = [];
    const params = [String(guildId), Number(id)];
    const add = (column, value) => { params.push(value); sets.push(`${column} = $${params.length}`); };
    if (patch.name !== undefined) add('name', patch.name);
    if (patch.eventType !== undefined) add('event_type', patch.eventType);
    if (patch.url !== undefined) add('url', patch.url);
    if (patch.headers !== undefined) add('headers', JSON.stringify(patch.headers || {}));
    if (patch.template !== undefined) add('template', JSON.stringify(patch.template || {}));
    if (patch.action !== undefined) add('action', patch.action);
    if (patch.channelId !== undefined) add('channel_id', patch.channelId);
    if (patch.enabled !== undefined) add('enabled', patch.enabled === true);
    if (patch.secretCiphertext !== undefined) add('secret_ciphertext', patch.secretCiphertext);
    if (patch.mask !== undefined) add('mask', patch.mask);
    if (!sets.length) return getWebhook(guildId, id);
    sets.push('updated_at = NOW()');
    const res = await integrationPool.query(
        `UPDATE integration_webhooks SET ${sets.join(', ')} WHERE guild_id = $1 AND id = $2 RETURNING *`,
        params
    );
    return mapWebhook(res.rows[0]);
}

async function deleteWebhook(guildId, id) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `DELETE FROM integration_webhooks WHERE guild_id = $1 AND id = $2`,
        [String(guildId), Number(id)]
    );
    return res.rowCount > 0;
}

async function listEnabledOutgoing(guildId, eventType) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_webhooks
         WHERE guild_id = $1 AND direction = 'outgoing' AND enabled = true AND event_type = $2`,
        [String(guildId), String(eventType)]
    );
    return res.rows.map(mapWebhook);
}

// ── Events (durable queue + cross-node claim) ───────────────────────────────

/**
 * Atomically claim an event. Returns the inserted row, or null when the
 * dedupe key already exists (another node — or an earlier retry — owns it).
 */
async function claimEvent({ guildId, direction = 'outgoing', eventType, webhookId = null, dedupeKey, payload = {} }) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_events (guild_id, direction, event_type, webhook_id, dedupe_key, payload, status)
         VALUES ($1,$2,$3,$4,$5,$6,'pending')
         ON CONFLICT (dedupe_key) DO NOTHING
         RETURNING *`,
        [String(guildId), direction, eventType, webhookId, String(dedupeKey), JSON.stringify(payload)]
    );
    return res.rows[0] || null;
}

async function markEvent(id, status, { attempts = null, error = null } = {}) {
    await ensureIntegrationTables();
    const sets = ['status = $2', 'processed_at = NOW()'];
    const params = [Number(id), String(status)];
    if (attempts != null) { params.push(Number(attempts)); sets.push(`attempts = $${params.length}`); }
    if (error != null) { params.push(String(error).slice(0, 1000)); sets.push(`last_error = $${params.length}`); }
    await integrationPool.query(
        `UPDATE integration_events SET ${sets.join(', ')} WHERE id = $1`,
        params
    ).catch((err) => console.error('[INTEGRATIONS] event update failed:', err.message));
}

async function listEvents(guildId, { limit = 50, direction = null, status = null } = {}) {
    await ensureIntegrationTables();
    const params = [String(guildId)];
    let sql = `SELECT * FROM integration_events WHERE guild_id = $1`;
    if (direction) { params.push(String(direction)); sql += ` AND direction = $${params.length}`; }
    if (status) { params.push(String(status)); sql += ` AND status = $${params.length}`; }
    params.push(Math.min(Number(limit) || 50, 200));
    sql += ` ORDER BY created_at DESC LIMIT $${params.length}`;
    const res = await integrationPool.query(sql, params);
    return res.rows.map((r) => ({
        id: Number(r.id), guildId: r.guild_id, direction: r.direction, eventType: r.event_type,
        webhookId: r.webhook_id, payload: r.payload, status: r.status, attempts: Number(r.attempts || 0),
        lastError: r.last_error || null, createdAt: r.created_at, processedAt: r.processed_at,
    }));
}

// ── Logs ────────────────────────────────────────────────────────────────────

async function addLog(guildId, { integrationId = null, kind = 'request', level = 'info', message, detail = {} } = {}) {
    await ensureIntegrationTables();
    await integrationPool.query(
        `INSERT INTO integration_logs (guild_id, integration_id, kind, level, message, detail)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [String(guildId), integrationId || null, kind, level, String(message || '').slice(0, 2000), JSON.stringify(detail || {})]
    ).catch((err) => console.error('[INTEGRATIONS] log write failed:', err.message));
}

async function listLogs(guildId, { limit = 50, kind = null } = {}) {
    await ensureIntegrationTables();
    const params = [String(guildId)];
    let sql = `SELECT * FROM integration_logs WHERE guild_id = $1`;
    if (kind) { params.push(String(kind)); sql += ` AND kind = $${params.length}`; }
    params.push(Math.min(Number(limit) || 50, 200));
    sql += ` ORDER BY created_at DESC LIMIT $${params.length}`;
    const res = await integrationPool.query(sql, params);
    return res.rows.map((r) => ({
        id: Number(r.id), integrationId: r.integration_id == null ? null : Number(r.integration_id),
        kind: r.kind, level: r.level, message: r.message, detail: r.detail, createdAt: r.created_at,
    }));
}

// ── Usage ───────────────────────────────────────────────────────────────────

async function bumpUsage(guildId, { requests = 0, executions = 0, deliveries = 0, errors = 0 } = {}) {
    await ensureIntegrationTables();
    await integrationPool.query(
        `INSERT INTO integration_usage (guild_id, day, requests, executions, webhook_deliveries, errors)
         VALUES ($1, CURRENT_DATE, $2, $3, $4, $5)
         ON CONFLICT (guild_id, day) DO UPDATE SET
            requests = integration_usage.requests + EXCLUDED.requests,
            executions = integration_usage.executions + EXCLUDED.executions,
            webhook_deliveries = integration_usage.webhook_deliveries + EXCLUDED.webhook_deliveries,
            errors = integration_usage.errors + EXCLUDED.errors`,
        [String(guildId), requests, executions, deliveries, errors]
    ).catch((err) => console.error('[INTEGRATIONS] usage write failed:', err.message));
}

async function getUsage(guildId, days = 30) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT day, requests, executions, webhook_deliveries, errors
         FROM integration_usage
         WHERE guild_id = $1 AND day >= CURRENT_DATE - ($2::int - 1)
         ORDER BY day ASC`,
        [String(guildId), Math.min(Math.max(Number(days) || 30, 1), 365)]
    );
    const rows = res.rows.map((r) => ({
        day: r.day instanceof Date ? r.day.toISOString().slice(0, 10) : String(r.day),
        requests: Number(r.requests), executions: Number(r.executions),
        deliveries: Number(r.webhook_deliveries), errors: Number(r.errors),
    }));
    const totals = rows.reduce((acc, r) => ({
        requests: acc.requests + r.requests,
        executions: acc.executions + r.executions,
        deliveries: acc.deliveries + r.deliveries,
        errors: acc.errors + r.errors,
    }), { requests: 0, executions: 0, deliveries: 0, errors: 0 });
    return { days: rows, totals };
}

// ── Generic secrets (incoming webhook signing keys) ─────────────────────────

async function setSecret(guildId, name, ciphertext, mask) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_secrets (guild_id, name, secret_ciphertext, mask)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (guild_id, name) DO UPDATE SET
            secret_ciphertext = EXCLUDED.secret_ciphertext, mask = EXCLUDED.mask, updated_at = NOW()
         RETURNING id, name, mask`,
        [String(guildId), String(name), ciphertext, mask]
    );
    return res.rows[0] || null;
}

async function getSecret(guildId, name) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT secret_ciphertext FROM integration_secrets WHERE guild_id = $1 AND name = $2`,
        [String(guildId), String(name)]
    );
    return res.rows[0] ? res.rows[0].secret_ciphertext : null;
}

async function listSecretMeta(guildId) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT name, mask, updated_at FROM integration_secrets WHERE guild_id = $1 ORDER BY name`,
        [String(guildId)]
    );
    return res.rows.map((r) => ({ name: r.name, mask: r.mask, updatedAt: r.updated_at }));
}

async function deleteSecret(guildId, name) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `DELETE FROM integration_secrets WHERE guild_id = $1 AND name = $2`,
        [String(guildId), String(name)]
    );
    return res.rowCount > 0;
}

// ── Shell command templates (owner-registered, global) ─────────────────────

function mapTemplate(row) {
    if (!row) return null;
    return {
        id: Number(row.id),
        name: row.name,
        description: row.description || '',
        executable: row.executable,
        args: Array.isArray(row.args) ? row.args : [],
        allowedArgs: Array.isArray(row.allowed_args) ? row.allowed_args : [],
        allowedGuilds: Array.isArray(row.allowed_guilds) ? row.allowed_guilds.map(String) : [],
        maxTimeoutMs: Number(row.max_timeout_ms),
        maxOutputBytes: Number(row.max_output_bytes),
        environment: row.environment,
        permissionLevel: row.permission_level,
        sensitive: row.sensitive === true,
        enabled: row.enabled === true,
        createdBy: row.created_by || null,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    };
}

async function listTemplates({ includeDisabled = true } = {}) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_command_templates ${includeDisabled ? '' : 'WHERE enabled = true'} ORDER BY name`
    );
    return res.rows.map(mapTemplate);
}

async function getTemplate(id) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_command_templates WHERE id = $1`,
        [Number(id)]
    );
    return mapTemplate(res.rows[0]);
}

async function createTemplate(data) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_command_templates
            (name, description, executable, args, allowed_args, allowed_guilds, max_timeout_ms, max_output_bytes,
             environment, permission_level, sensitive, enabled, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
        [
            data.name, data.description || '', data.executable,
            JSON.stringify(data.args || []), JSON.stringify(data.allowedArgs || []),
            JSON.stringify(data.allowedGuilds || []), data.maxTimeoutMs, data.maxOutputBytes,
            data.environment || 'restricted', data.permissionLevel || 'owner',
            data.sensitive !== false, data.enabled === true, data.createdBy || null,
        ]
    );
    return mapTemplate(res.rows[0]);
}

async function updateTemplate(id, patch = {}) {
    await ensureIntegrationTables();
    const sets = [];
    const params = [Number(id)];
    const add = (column, value) => { params.push(value); sets.push(`${column} = $${params.length}`); };
    if (patch.description !== undefined) add('description', patch.description);
    if (patch.allowedArgs !== undefined) add('allowed_args', JSON.stringify(patch.allowedArgs || []));
    if (patch.allowedGuilds !== undefined) add('allowed_guilds', JSON.stringify(patch.allowedGuilds || []));
    if (patch.maxTimeoutMs !== undefined) add('max_timeout_ms', patch.maxTimeoutMs);
    if (patch.maxOutputBytes !== undefined) add('max_output_bytes', patch.maxOutputBytes);
    if (patch.sensitive !== undefined) add('sensitive', patch.sensitive === true);
    if (patch.enabled !== undefined) add('enabled', patch.enabled === true);
    if (!sets.length) return getTemplate(id);
    sets.push('updated_at = NOW()');
    const res = await integrationPool.query(
        `UPDATE integration_command_templates SET ${sets.join(', ')} WHERE id = $1 RETURNING *`,
        params
    );
    return mapTemplate(res.rows[0]);
}

async function deleteTemplate(id) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `DELETE FROM integration_command_templates WHERE id = $1`,
        [Number(id)]
    );
    return res.rowCount > 0;
}

// ── Shell executions (append-only audit) ────────────────────────────────────

async function addExecution(guildId, data) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `INSERT INTO integration_command_executions
            (guild_id, template_id, template_name, actor_id, actor_name, args, status, exit_code, stdout, stderr, duration_ms)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id, created_at`,
        [
            String(guildId), Number(data.templateId), data.templateName,
            data.actorId || null, data.actorName || null, JSON.stringify(data.args || {}),
            data.status || 'running', data.exitCode == null ? null : Number(data.exitCode),
            data.stdout || null, data.stderr || null, data.durationMs == null ? null : Number(data.durationMs),
        ]
    );
    return res.rows[0] ? { id: Number(res.rows[0].id), createdAt: res.rows[0].created_at } : null;
}

async function listExecutions(guildId, { limit = 25 } = {}) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT * FROM integration_command_executions WHERE guild_id = $1 ORDER BY created_at DESC LIMIT $2`,
        [String(guildId), Math.min(Number(limit) || 25, 100)]
    );
    return res.rows.map((r) => ({
        id: Number(r.id), templateId: Number(r.template_id), templateName: r.template_name,
        actorId: r.actor_id, actorName: r.actor_name, args: r.args, status: r.status,
        exitCode: r.exit_code == null ? null : Number(r.exit_code), stdout: r.stdout || '',
        stderr: r.stderr || '', durationMs: r.duration_ms == null ? null : Number(r.duration_ms),
        createdAt: r.created_at,
    }));
}

// ── Global settings (kill switch) ───────────────────────────────────────────

async function getSetting(key, fallback = null) {
    await ensureIntegrationTables();
    const res = await integrationPool.query(
        `SELECT value FROM integration_settings WHERE key = $1`,
        [String(key)]
    );
    if (!res.rows[0]) return fallback;
    return res.rows[0].value;
}

async function setSetting(key, value) {
    await ensureIntegrationTables();
    await integrationPool.query(
        `INSERT INTO integration_settings (key, value) VALUES ($1,$2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
        [String(key), JSON.stringify(value === undefined ? null : value)]
    );
    return value;
}

// ── Distributed rate limits ─────────────────────────────────────────────────

/**
 * Consume one token from a per-guild sliding window stored in Postgres, so
 * every shard node enforces the same budget (an in-memory limiter would let a
 * three-node fleet send three times the allowance).
 */
async function consumeRateLimit(guildId, bucket, limit, windowSeconds = 60) {
    await ensureIntegrationTables();
    const win = Math.max(1, Number(windowSeconds) || 60);
    const res = await integrationPool.query(
        `INSERT INTO integration_rate_limits (guild_id, bucket, window_start, count)
         VALUES ($1, $2, to_timestamp(floor(extract(epoch from now()) / $3) * $3), 1)
         ON CONFLICT (guild_id, bucket, window_start)
         DO UPDATE SET count = integration_rate_limits.count + 1
         RETURNING count, window_start`,
        [String(guildId), String(bucket), win]
    );
    const row = res.rows[0];
    const count = row ? Number(row.count) : 1;
    const windowStart = row && row.window_start ? new Date(row.window_start) : new Date();
    return {
        allowed: count <= Number(limit),
        count,
        limit: Number(limit),
        resetAt: new Date(windowStart.getTime() + win * 1000).toISOString(),
    };
}

// ── Retention cleanup ───────────────────────────────────────────────────────

async function cleanupOldRecords(retentionDays = 30) {
    await ensureIntegrationTables();
    const days = Math.max(1, Number(retentionDays) || 30);
    const out = {};
    const run = async (table, key) => {
        const res = await integrationPool.query(
            `DELETE FROM ${table} WHERE created_at < NOW() - ($1::int * INTERVAL '1 day')`,
            [days]
        ).catch((err) => {
            console.error(`[INTEGRATIONS] cleanup ${table} failed:`, err.message);
            return { rowCount: 0 };
        });
        out[key] = res.rowCount || 0;
    };
    await run('integration_logs', 'logs');
    await run('integration_events', 'events');
    await run('integration_command_executions', 'executions');
    await integrationPool.query(
        `DELETE FROM integration_rate_limits WHERE window_start < NOW() - INTERVAL '1 day'`
    ).catch(() => {});
    return out;
}

module.exports = {
    // integrations
    listIntegrations, getIntegration, countIntegrations, createIntegration, updateIntegration, deleteIntegration,
    // credentials
    setCredential, listCredentialMeta, getCredentialRow, deleteCredential,
    // endpoints
    listEndpoints, getEndpoint, countEndpoints, createEndpoint, deleteEndpoint,
    // permissions
    getGuildPermissions, setGuildPermission,
    // webhooks
    listWebhooks, getWebhook, getWebhookRow, getWebhookByToken, countWebhooks,
    createWebhook, updateWebhook, deleteWebhook, listEnabledOutgoing,
    // events
    claimEvent, markEvent, listEvents,
    // logs / usage / secrets
    addLog, listLogs, bumpUsage, getUsage,
    setSecret, getSecret, listSecretMeta, deleteSecret,
    // shell templates + executions
    listTemplates, getTemplate, createTemplate, updateTemplate, deleteTemplate,
    addExecution, listExecutions,
    // settings / limits / cleanup
    getSetting, setSetting, consumeRateLimit, cleanupOldRecords,
};
