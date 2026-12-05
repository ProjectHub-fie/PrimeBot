const crypto = require('crypto');

const { requireAuth, requireGuildAdmin, guildPage } = require('./auth');
const discord = require('./discord');
const dashboardDb = require('./db');
const guildPages = require('./render/guild-pages');
const L = require('./render/layout');

const repo = require('../utils/integrations/repo');
const vault = require('../utils/integrations/vault');
const apiEngine = require('../utils/integrations/apiEngine');
const webhooks = require('../utils/integrations/webhookManager');
const shellRunner = require('../utils/integrations/shellRunner');
const { getProviders, getProvider } = require('../utils/integrations/providers');
const { assertSafeUrl } = require('../utils/integrations/safeHttp');
const {
    ValidationError, normalizeEndpoint, normalizeWebhook, normalizeName,
} = require('../utils/integrations/validators');
const {
    AUTH_TYPES, EVENT_TYPES, PERMISSIONS, DEFAULT_PERMISSIONS, getLimits,
} = require('../shared/integrationConstants');
const botRoles = require('../utils/botRoles');

/**
 * Integration Hub routes (page + JSON API).
 *
 * Every guild route is guarded by requireAuth + requireGuildAdmin and then by
 * the guild's own capability matrix. Guild ids come only from the authenticated
 * route parameter, and the repo layer includes guild_id in every WHERE clause,
 * so cross-guild access is impossible even if a client supplies another id.
 *
 * The single public route is the incoming webhook receiver: it is keyed by an
 * unguessable token and verified by HMAC when a secret is configured.
 */

const GUILD_ID_RE = /^\d{17,20}$/;

function recordAudit(req, content) {
    const user = req.session && req.session.user;
    dashboardDb.addWebsiteLog(req.guild.id, {
        adminUserId: (user && user.id) || '',
        adminUsername: (user && (user.globalName || user.username)) || 'Unknown',
        content,
    }).catch((err) => console.error('[INTEGRATIONS] audit write failed:', err.message));
}

function fail(res, err, fallback = 'Something went wrong.') {
    if (err instanceof ValidationError) return res.status(400).json({ error: err.message, reason: err.code });
    if (err && err.status === 400) return res.status(400).json({ error: err.message, reason: err.code || 'invalid' });
    console.error('[INTEGRATIONS API]', err && err.message);
    return res.status(500).json({ error: fallback });
}

function parseJsonField(value, field) {
    if (value == null || value === '') return null;
    if (typeof value === 'object') return value;
    try {
        return JSON.parse(String(value));
    } catch {
        throw new ValidationError(`"${field}" must be valid JSON.`, 'bad_json', field);
    }
}

function baseUrlFor(req) {
    const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
    const host = req.headers['x-forwarded-host'] || req.get('host');
    return `${proto}://${host}`;
}

function publicHookUrl(req, token) {
    return `${baseUrlFor(req)}/api/integrations/hooks/${token}`;
}

// ── Permission middleware ───────────────────────────────────────────────────

function requireIntegrationPermission(permission) {
    return async function (req, res, next) {
        try {
            const perms = await repo.getGuildPermissions(req.guild.id);
            if (!perms[permission]) {
                return res.status(403).json({
                    error: 'That capability is disabled for this server in the Integration Hub security settings.',
                    reason: 'permission_denied',
                    permission,
                });
            }
            req.integrationPermissions = perms;
            return next();
        } catch (err) {
            console.error('[INTEGRATIONS API] permission check failed:', err.message);
            return res.status(500).json({ error: 'Could not verify integration permissions.' });
        }
    };
}

function requireOwner(req, res, next) {
    const userId = req.user && req.user.id;
    if (!userId || !botRoles.isConfigOwner(userId)) {
        return res.status(403).json({
            error: 'Only the bot owner can manage shell command templates.',
            reason: 'owner_only',
        });
    }
    return next();
}

// ── Page data ───────────────────────────────────────────────────────────────

async function buildPageData(req, guild) {
    const guildId = guild.id;
    const limits = getLimits();
    const empty = (p) => p.catch((err) => {
        console.error('[INTEGRATIONS] page data read failed:', err.message);
        return [];
    });

    const [integrations, incomingRaw, outgoingRaw, events, logs, usage, executions, templates, shellStatus, permissions] = await Promise.all([
        empty(repo.listIntegrations(guildId)),
        empty(repo.listWebhooks(guildId, 'incoming')),
        empty(repo.listWebhooks(guildId, 'outgoing')),
        empty(repo.listEvents(guildId, { limit: 20 })),
        empty(repo.listLogs(guildId, { limit: 60 })),
        repo.getUsage(guildId, 30).catch(() => ({ days: [], totals: { requests: 0, executions: 0, deliveries: 0, errors: 0 } })),
        empty(repo.listExecutions(guildId, { limit: 25 })),
        empty(repo.listTemplates({ includeDisabled: true })),
        shellRunner.getStatus().catch(() => ({ available: false, reason: 'Shell status unavailable.' })),
        repo.getGuildPermissions(guildId).catch(() => ({ ...DEFAULT_PERMISSIONS })),
    ]);

    const endpointsByIntegration = {};
    const credentialsByIntegration = {};
    await Promise.all(integrations.map(async (i) => {
        endpointsByIntegration[i.id] = await empty(repo.listEndpoints(guildId, i.id));
        credentialsByIntegration[i.id] = await empty(repo.listCredentialMeta(guildId, i.id));
    }));

    const incoming = incomingRaw.map((w) => ({
        ...w,
        url: w.token ? publicHookUrl(req, w.token) : w.url,
        secretCiphertext: undefined,
    }));

    const owner = Boolean(req.user && botRoles.isConfigOwner(req.user.id));
    // Templates are global and owner-registered. A non-owner only sees the ones
    // the owner has explicitly authorized for THIS server (an empty
    // allowedGuilds list means owner-only, so it is hidden from server admins).
    const visibleTemplates = owner
        ? templates
        : templates.filter((t) => (t.allowedGuilds || []).includes(String(guildId)));

    return {
        guildId,
        integrations,
        endpointsByIntegration,
        credentialsByIntegration,
        incoming,
        outgoing: outgoingRaw,
        events,
        logs,
        usage,
        executions,
        templates: visibleTemplates,
        shellStatus,
        permissions,
        vaultConfigured: vault.isConfigured(),
        isOwner: owner,
        limits,
        providers: getProviders(),
        eventTypes: EVENT_TYPES,
        permissionsCatalog: PERMISSIONS,
        authTypes: AUTH_TYPES,
        channels: guild._channels || [],
    };
}

// ── Registration ────────────────────────────────────────────────────────────

function register(app) {
    // ── Page ────────────────────────────────────────────────────────────────
    app.get('/guild/:guildId/integrations',
        requireAuth,
        guildPage({ config: [], selectors: true, betaGates: true }),
        async (req, res) => {
            try {
                const perms = await repo.getGuildPermissions(req.guild.id).catch(() => ({ ...DEFAULT_PERMISSIONS }));
                if (!perms.read) {
                    const body = `<div class="card"><div class="alert alert-error">The Integration Hub has been disabled for this server by its administrators.</div><p><a href="/guild/${encodeURIComponent(req.guild.id)}/prefix">← Back to settings</a></p></div>`;
                    return res.status(403).type('html').send(L.render({ title: 'PrimeBot · Integrations', body, user: req.user }));
                }
                req.guild._integrations = await buildPageData(req, req.guild);
                res.type('html').send(guildPages.integrationsPage({ guild: req.guild, user: req.user }));
            } catch (err) {
                console.error('[INTEGRATIONS] page render failed:', err.message);
                const body = `<div class="card"><div class="alert alert-error">Could not load the Integration Hub.</div><p><a href="/">← Back to servers</a></p></div>`;
                res.status(500).type('html').send(L.render({ title: 'PrimeBot · Integrations', body, user: req.user }));
            }
        });

    // `/integrations` — land on the first server the user can manage.
    app.get('/integrations', requireAuth, async (req, res) => {
        try {
            const accessToken = req.session && req.session.accessToken;
            let guilds = req.session.guilds;
            const fetchedAt = req.session.guildsFetchedAt || 0;
            if (!Array.isArray(guilds) || Date.now() - fetchedAt > 10 * 60 * 1000) {
                guilds = await discord.getUserGuilds(accessToken);
                req.session.guilds = guilds;
                req.session.guildsFetchedAt = Date.now();
            }
            const manageable = (guilds || []).filter((g) => g.owner || discord.canManageGuild(g.permissions));
            if (!manageable.length) return res.redirect('/');
            return res.redirect(`/guild/${manageable[0].id}/integrations`);
        } catch (err) {
            console.error('[INTEGRATIONS] /integrations redirect failed:', err.message);
            return res.redirect('/');
        }
    });

    // ── Summary ─────────────────────────────────────────────────────────────
    app.get('/api/guilds/:guildId/integrations',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('read'),
        async (req, res) => {
            try {
                const data = await buildPageData(req, req.guild);
                res.json(data);
            } catch (err) {
                fail(res, err, 'Failed to load integrations.');
            }
        });

    app.get('/api/guilds/:guildId/integrations/logs',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('logs'),
        async (req, res) => {
            try {
                const logs = await repo.listLogs(req.guild.id, { limit: Number(req.query.limit) || 60 });
                res.json({ logs });
            } catch (err) {
                fail(res, err, 'Failed to load logs.');
            }
        });

    app.get('/api/guilds/:guildId/integrations/usage',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('logs'),
        async (req, res) => {
            try {
                res.json(await repo.getUsage(req.guild.id, Number(req.query.days) || 30));
            } catch (err) {
                fail(res, err, 'Failed to load usage.');
            }
        });

    // ── Custom integrations ─────────────────────────────────────────────────
    app.post('/api/guilds/:guildId/integrations',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const limits = getLimits();
                const count = await repo.countIntegrations(req.guild.id);
                if (count >= limits.maxIntegrationsPerGuild) {
                    return res.status(429).json({
                        error: `This server has reached its limit of ${limits.maxIntegrationsPerGuild} integrations.`,
                        reason: 'integration_limit',
                    });
                }
                const name = normalizeName(req.body && req.body.name);
                const rawBase = String((req.body && req.body.baseUrl) || '').trim();
                if (!rawBase) throw new ValidationError('A base URL is required.', 'required', 'baseUrl');
                const url = assertSafeUrl(rawBase);
                const authType = AUTH_TYPES.some((a) => a.key === req.body.authType) ? req.body.authType : 'none';

                const integration = await repo.createIntegration(req.guild.id, {
                    kind: 'custom',
                    name,
                    baseUrl: url.origin + url.pathname.replace(/\/$/, ''),
                    config: { authType },
                    createdBy: req.user.id,
                });

                // Optional credentials supplied with the create form.
                const creds = [];
                if (req.body.apiKey) creds.push(['apiKey', req.body.apiKey]);
                if (req.body.token) creds.push(['token', req.body.token]);
                if (req.body.username) creds.push(['username', req.body.username]);
                if (req.body.password) creds.push(['password', req.body.password]);
                if (req.body.apiKeyHeader) creds.push(['apiKeyHeader', String(req.body.apiKeyHeader)]);
                if (creds.length) {
                    if (!vault.isConfigured()) {
                        await repo.deleteIntegration(req.guild.id, integration.id).catch(() => {});
                        return res.status(400).json({
                            error: 'The credential vault is not configured. Set INTEGRATION_ENCRYPTION_KEY before storing credentials.',
                            reason: 'vault_unconfigured',
                        });
                    }
                    for (const [cname, value] of creds) {
                        const envelope = vault.encryptSecret(value, { guildId: req.guild.id, integrationId: integration.id, name: cname });
                        await repo.setCredential(req.guild.id, integration.id, cname, envelope, vault.maskSecret(value));
                    }
                }
                recordAudit(req, `Created integration "${integration.name}"`);
                res.json({ integration });
            } catch (err) {
                fail(res, err, 'Failed to create the integration.');
            }
        });

    app.delete('/api/guilds/:guildId/integrations/:id',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const ok = await repo.deleteIntegration(req.guild.id, req.params.id);
                if (!ok) return res.status(404).json({ error: 'Integration not found.' });
                recordAudit(req, `Deleted integration #${req.params.id}`);
                res.json({ ok: true });
            } catch (err) {
                fail(res, err, 'Failed to delete the integration.');
            }
        });

    // ── Official provider connection ────────────────────────────────────────
    app.post('/api/guilds/:guildId/integrations/official',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const provider = getProvider(req.body && req.body.provider);
                if (!provider) throw new ValidationError('Unknown official provider.', 'unknown_provider');
                if (!vault.isConfigured()) {
                    return res.status(400).json({
                        error: 'The credential vault is not configured. Set INTEGRATION_ENCRYPTION_KEY before connecting a provider.',
                        reason: 'vault_unconfigured',
                    });
                }
                const limits = getLimits();
                const name = normalizeName((req.body && req.body.name) || provider.label);
                let baseUrl = provider.baseUrl;
                if (provider.id === 'uptime-kuma') {
                    const raw = String((req.body && req.body.baseUrl) || '').trim();
                    if (!raw) throw new ValidationError('An instance base URL is required for Uptime Kuma.', 'required', 'baseUrl');
                    baseUrl = assertSafeUrl(raw).origin;
                }

                const existing = (await repo.listIntegrations(req.guild.id, { kind: 'official' }))
                    .find((i) => i.provider === provider.id && i.name === name);
                if (!existing && (await repo.countIntegrations(req.guild.id)) >= limits.maxIntegrationsPerGuild) {
                    return res.status(429).json({ error: 'Integration limit reached for this server.', reason: 'integration_limit' });
                }

                const integration = existing
                    ? await repo.updateIntegration(req.guild.id, existing.id, { baseUrl, enabled: true })
                    : await repo.createIntegration(req.guild.id, {
                        kind: 'official', provider: provider.id, name, baseUrl,
                        config: { authType: provider.authType }, createdBy: req.user.id,
                    });

                const credentials = (req.body && req.body.credentials) || {};
                let saved = 0;
                for (const field of provider.credentialFields) {
                    const value = credentials[field.name];
                    if (value == null || value === '') {
                        if (field.required && !existing) {
                            return res.status(400).json({
                                error: `${field.label} is required to connect ${provider.label}.`,
                                reason: 'missing_credential', field: field.name,
                            });
                        }
                        continue;
                    }
                    const envelope = vault.encryptSecret(String(value), {
                        guildId: req.guild.id, integrationId: integration.id, name: field.name,
                    });
                    await repo.setCredential(req.guild.id, integration.id, field.name, envelope, vault.maskSecret(String(value)));
                    saved += 1;
                }

                recordAudit(req, `Connected ${provider.label} integration "${integration.name}"`);
                res.json({ integration, saved });
            } catch (err) {
                fail(res, err, 'Failed to connect the provider.');
            }
        });

    // ── Credentials ─────────────────────────────────────────────────────────
    app.post('/api/guilds/:guildId/integrations/:id/credentials',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                if (!vault.isConfigured()) {
                    return res.status(400).json({ error: 'The credential vault is not configured (INTEGRATION_ENCRYPTION_KEY).', reason: 'vault_unconfigured' });
                }
                const integration = await repo.getIntegration(req.guild.id, req.params.id);
                if (!integration) return res.status(404).json({ error: 'Integration not found.' });
                const name = normalizeName((req.body && req.body.name) || '');
                if (!/^[A-Za-z0-9_.-]{1,80}$/.test(name)) {
                    throw new ValidationError('Credential name may only contain letters, numbers, dot, dash and underscore.', 'bad_name', 'name');
                }
                const value = String((req.body && req.body.value) || '');
                if (!value) throw new ValidationError('A credential value is required.', 'required', 'value');
                if (value.length > 8192) throw new ValidationError('That credential value is too long.', 'too_long', 'value');
                const envelope = vault.encryptSecret(value, { guildId: req.guild.id, integrationId: integration.id, name });
                const row = await repo.setCredential(req.guild.id, integration.id, name, envelope, vault.maskSecret(value));
                recordAudit(req, `Updated credential "${name}" on "${integration.name}"`);
                res.json({ credential: row });
            } catch (err) {
                fail(res, err, 'Failed to save the credential.');
            }
        });

    app.delete('/api/guilds/:guildId/integrations/:id/credentials/:name',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const ok = await repo.deleteCredential(req.guild.id, req.params.id, req.params.name);
                if (!ok) return res.status(404).json({ error: 'Credential not found.' });
                recordAudit(req, `Deleted credential "${req.params.name}"`);
                res.json({ ok: true });
            } catch (err) {
                fail(res, err, 'Failed to delete the credential.');
            }
        });

    // ── Endpoints ───────────────────────────────────────────────────────────
    app.post('/api/guilds/:guildId/integrations/:id/endpoints',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const integration = await repo.getIntegration(req.guild.id, req.params.id);
                if (!integration) return res.status(404).json({ error: 'Integration not found.' });
                const limits = getLimits();
                const count = await repo.countEndpoints(req.guild.id, integration.id);
                if (count >= limits.maxEndpointsPerIntegration) {
                    return res.status(429).json({
                        error: `This integration has reached its limit of ${limits.maxEndpointsPerIntegration} endpoints.`,
                        reason: 'endpoint_limit',
                    });
                }
                const body = req.body || {};
                const normalized = normalizeEndpoint({
                    ...body,
                    headers: parseJsonField(body.headers, 'headers') || {},
                    query: parseJsonField(body.query, 'query') || {},
                }, { limits });
                const endpoint = await repo.createEndpoint(req.guild.id, integration.id, normalized);
                recordAudit(req, `Added endpoint "${endpoint.name}" to "${integration.name}"`);
                res.json({ endpoint });
            } catch (err) {
                fail(res, err, 'Failed to save the endpoint.');
            }
        });

    app.delete('/api/guilds/:guildId/integrations/:id/endpoints/:endpointId',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const ok = await repo.deleteEndpoint(req.guild.id, req.params.id, req.params.endpointId);
                if (!ok) return res.status(404).json({ error: 'Endpoint not found.' });
                res.json({ ok: true });
            } catch (err) {
                fail(res, err, 'Failed to delete the endpoint.');
            }
        });

    // ── Test / execute ──────────────────────────────────────────────────────
    app.post('/api/guilds/:guildId/integrations/:id/test',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('execute'),
        async (req, res) => {
            try {
                const integration = await repo.getIntegration(req.guild.id, req.params.id);
                if (!integration) return res.status(404).json({ error: 'Integration not found.' });
                if (!integration.enabled) return res.status(400).json({ error: 'Enable this integration before running it.', reason: 'disabled' });

                const actor = { id: req.user.id, name: req.user.globalName || req.user.username };
                const body = req.body || {};
                let args = body.args;
                if (typeof args === 'string') args = parseJsonField(args, 'args') || {};
                if (args == null) args = {};

                let result;
                if (body.action) {
                    result = await apiEngine.executeProviderAction({
                        guildId: req.guild.id, integration, actionKey: body.action, args, actor,
                    });
                } else if (body.endpointId) {
                    const endpoint = await repo.getEndpoint(req.guild.id, integration.id, body.endpointId);
                    if (!endpoint) return res.status(404).json({ error: 'Endpoint not found.' });
                    result = await apiEngine.executeRequest({ guildId: req.guild.id, integration, endpoint, args, actor });
                } else if (body.endpoint) {
                    const endpointInput = {
                        ...body.endpoint,
                        headers: parseJsonField(body.endpoint.headers, 'headers') || {},
                        query: parseJsonField(body.endpoint.query, 'query') || {},
                    };
                    result = await apiEngine.testAdHoc({ guildId: req.guild.id, integration, endpointInput, args, actor });
                } else if (integration.provider) {
                    result = await apiEngine.testConnection({ guildId: req.guild.id, integration });
                } else {
                    throw new ValidationError('Choose an action or an endpoint to run.', 'missing_target');
                }
                res.json({ result });
            } catch (err) {
                fail(res, err, 'The request could not be run.');
            }
        });

    // ── Webhooks ────────────────────────────────────────────────────────────
    app.get('/api/guilds/:guildId/integrations/webhooks',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('webhooks'),
        async (req, res) => {
            try {
                const [incoming, outgoing] = await Promise.all([
                    repo.listWebhooks(req.guild.id, 'incoming'),
                    repo.listWebhooks(req.guild.id, 'outgoing'),
                ]);
                res.json({
                    incoming: incoming.map((w) => ({ ...w, url: w.token ? publicHookUrl(req, w.token) : w.url })),
                    outgoing,
                });
            } catch (err) {
                fail(res, err, 'Failed to load webhooks.');
            }
        });

    app.post('/api/guilds/:guildId/integrations/webhooks',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('webhooks'),
        async (req, res) => {
            try {
                const limits = getLimits();
                const count = await repo.countWebhooks(req.guild.id);
                if (count >= limits.maxWebhooksPerGuild) {
                    return res.status(429).json({ error: `Webhook limit reached (${limits.maxWebhooksPerGuild}).`, reason: 'webhook_limit' });
                }
                const body = req.body || {};
                const direction = body.direction === 'incoming' ? 'incoming' : 'outgoing';
                const normalized = normalizeWebhook(body, { direction });

                let providedSecret = body.secret ? String(body.secret) : null;
                let generatedSecret = null;
                if (direction === 'incoming' && !providedSecret) {
                    generatedSecret = crypto.randomBytes(32).toString('hex');
                    providedSecret = generatedSecret;
                }
                if (providedSecret) {
                    if (!vault.isConfigured()) {
                        return res.status(400).json({
                            error: 'The credential vault is not configured (INTEGRATION_ENCRYPTION_KEY), so a signing secret cannot be stored.',
                            reason: 'vault_unconfigured',
                        });
                    }
                    if (providedSecret.length < 16) {
                        throw new ValidationError('The signing secret must be at least 16 characters.', 'weak_secret', 'secret');
                    }
                }

                let url = null;
                if (direction === 'outgoing') {
                    url = assertSafeUrl(normalized.url).href;
                }

                const token = direction === 'incoming' ? crypto.randomBytes(24).toString('hex') : null;
                let hook = await repo.createWebhook(req.guild.id, {
                    ...normalized,
                    url,
                    token,
                    secretCiphertext: null,
                    mask: null,
                });

                // Encrypt after the insert so the AAD can bind the secret to the
                // row id — the same context the receiver and dispatcher use.
                if (providedSecret) {
                    const envelope = vault.encryptSecret(providedSecret, {
                        guildId: req.guild.id, name: `webhook:${hook.id}`,
                    });
                    hook = await repo.updateWebhook(req.guild.id, hook.id, {
                        secretCiphertext: envelope,
                        mask: vault.maskSecret(providedSecret),
                    });
                }

                recordAudit(req, `Created ${direction} webhook "${hook.name}"`);
                res.json({
                    webhook: {
                        ...hook,
                        url: direction === 'incoming' ? publicHookUrl(req, token) : hook.url,
                    },
                    // Shown exactly once, at creation. Never returned again.
                    secret: generatedSecret,
                });
            } catch (err) {
                fail(res, err, 'Failed to create the webhook.');
            }
        });

    app.delete('/api/guilds/:guildId/integrations/webhooks/:id',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('webhooks'),
        async (req, res) => {
            try {
                const ok = await repo.deleteWebhook(req.guild.id, req.params.id);
                if (!ok) return res.status(404).json({ error: 'Webhook not found.' });
                recordAudit(req, `Deleted webhook #${req.params.id}`);
                res.json({ ok: true });
            } catch (err) {
                fail(res, err, 'Failed to delete the webhook.');
            }
        });

    // ── Permissions matrix ──────────────────────────────────────────────────
    app.patch('/api/guilds/:guildId/integrations/permissions',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('manage'),
        async (req, res) => {
            try {
                const permission = String((req.body && req.body.permission) || '');
                if (!PERMISSIONS.some((p) => p.key === permission)) {
                    throw new ValidationError('Unknown permission.', 'bad_permission', 'permission');
                }
                const enabled = req.body.enabled === true;
                const row = await repo.setGuildPermission(req.guild.id, permission, enabled);
                recordAudit(req, `Set integration permission "${permission}" to ${enabled ? 'enabled' : 'disabled'}`);
                res.json({ permission: row });
            } catch (err) {
                fail(res, err, 'Failed to update the permission.');
            }
        });

    // ── Shell commands ──────────────────────────────────────────────────────
    app.get('/api/guilds/:guildId/integrations/shell',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('read'),
        async (req, res) => {
            try {
                const [status, templates, executions] = await Promise.all([
                    shellRunner.getStatus(),
                    repo.listTemplates({ includeDisabled: false }),
                    repo.listExecutions(req.guild.id, { limit: 25 }),
                ]);
                const visible = templates.filter((t) => (t.allowedGuilds || []).length === 0
                    || t.allowedGuilds.includes(String(req.guild.id)));
                res.json({ status, templates: visible, executions });
            } catch (err) {
                fail(res, err, 'Failed to load shell commands.');
            }
        });

    app.post('/api/guilds/:guildId/integrations/shell/execute',
        requireAuth, requireGuildAdmin, requireIntegrationPermission('shell'),
        async (req, res) => {
            try {
                const body = req.body || {};
                let args = body.args;
                if (typeof args === 'string') args = parseJsonField(args, 'args') || {};
                const templateId = Number(body.templateId);
                if (!Number.isInteger(templateId) || templateId <= 0) {
                    throw new ValidationError('Choose a command to run.', 'missing_template', 'templateId');
                }
                const template = await repo.getTemplate(templateId).catch(() => null);
                if (template && template.sensitive && body.confirm !== true) {
                    return res.status(409).json({
                        error: 'This command is marked sensitive. Confirm the execution to continue.',
                        reason: 'confirmation_required',
                    });
                }
                const result = await shellRunner.executeTemplate({
                    guildId: req.guild.id,
                    templateId,
                    args: args || {},
                    actor: { id: req.user.id, name: req.user.globalName || req.user.username },
                });
                recordAudit(req, `Ran shell command template #${templateId} (${result.status})`);
                res.status(result.ok ? 200 : (result.status === 'denied' ? 403 : 200)).json({ result });
            } catch (err) {
                fail(res, err, 'The command could not be run.');
            }
        });

    app.post('/api/guilds/:guildId/integrations/shell/templates',
        requireAuth, requireGuildAdmin, requireOwner,
        async (req, res) => {
            try {
                const body = req.body || {};
                const name = normalizeName(body.name);
                const executable = String(body.executable || '').trim();
                if (!executable.startsWith('/')) {
                    throw new ValidationError('The executable must be an absolute path.', 'bad_executable', 'executable');
                }
                const fixedArgs = String(body.fixedArgs || '').trim()
                    ? String(body.fixedArgs).trim().split(/\s+/)
                    : [];
                const allowedArgs = parseJsonField(body.allowedArgs, 'allowedArgs') || [];
                if (!Array.isArray(allowedArgs)) {
                    throw new ValidationError('allowedArgs must be a JSON array.', 'bad_schema', 'allowedArgs');
                }
                const allowedGuilds = String(body.allowedGuilds || '')
                    .split(',')
                    .map((s) => s.trim())
                    .filter((s) => GUILD_ID_RE.test(s));
                const limits = getLimits();
                const template = await repo.createTemplate({
                    name,
                    description: String(body.description || '').slice(0, 500),
                    executable,
                    args: fixedArgs,
                    allowedArgs,
                    allowedGuilds,
                    maxTimeoutMs: Math.min(Number(body.maxTimeoutMs) || 10000, limits.shellMaxTimeoutMs),
                    maxOutputBytes: limits.shellMaxOutputBytes,
                    environment: 'restricted',
                    permissionLevel: 'owner',
                    sensitive: body.sensitive !== false,
                    enabled: body.enabled === true,
                    createdBy: req.user.id,
                });
                recordAudit(req, `Registered shell command template "${template.name}"`);
                res.json({ template });
            } catch (err) {
                if (err && err.code === '23505') {
                    return res.status(409).json({ error: 'A command template with that name already exists.', reason: 'duplicate' });
                }
                fail(res, err, 'Failed to register the command template.');
            }
        });

    app.patch('/api/guilds/:guildId/integrations/shell/templates/:id',
        requireAuth, requireGuildAdmin, requireOwner,
        async (req, res) => {
            try {
                const patch = {};
                if (req.body && req.body.enabled !== undefined) patch.enabled = req.body.enabled === true;
                if (req.body && req.body.description !== undefined) patch.description = String(req.body.description).slice(0, 500);
                if (req.body && req.body.allowedGuilds !== undefined) {
                    patch.allowedGuilds = String(req.body.allowedGuilds || '')
                        .split(',').map((s) => s.trim()).filter((s) => GUILD_ID_RE.test(s));
                }
                const template = await repo.updateTemplate(req.params.id, patch);
                if (!template) return res.status(404).json({ error: 'Template not found.' });
                res.json({ template });
            } catch (err) {
                fail(res, err, 'Failed to update the command template.');
            }
        });

    app.delete('/api/guilds/:guildId/integrations/shell/templates/:id',
        requireAuth, requireGuildAdmin, requireOwner,
        async (req, res) => {
            try {
                const ok = await repo.deleteTemplate(req.params.id);
                if (!ok) return res.status(404).json({ error: 'Template not found.' });
                recordAudit(req, `Deleted shell command template #${req.params.id}`);
                res.json({ ok: true });
            } catch (err) {
                fail(res, err, 'Failed to delete the command template.');
            }
        });

    app.post('/api/guilds/:guildId/integrations/shell/kill-switch',
        requireAuth, requireGuildAdmin, requireOwner,
        async (req, res) => {
            try {
                const engaged = req.body && req.body.engaged === true;
                await shellRunner.setKillSwitch(engaged);
                recordAudit(req, `${engaged ? 'Engaged' : 'Released'} the shell kill switch`);
                const status = await shellRunner.getStatus();
                res.json({ status });
            } catch (err) {
                fail(res, err, 'Failed to update the kill switch.');
            }
        });

    // ── Public incoming webhook receiver ────────────────────────────────────
    // No session: the unguessable token identifies the webhook and the HMAC
    // signature (when configured) proves the sender.
    app.post('/api/integrations/hooks/:token', async (req, res) => {
        try {
            const rawBody = req.rawBody != null ? req.rawBody : JSON.stringify(req.body || {});
            const result = await webhooks.receiveIncoming({
                token: req.params.token,
                rawBody,
                headers: req.headers,
                sendDiscordMessage: (channelId, payload) => discord.sendChannelMessage(channelId, payload),
            });
            if (!result.ok) return res.status(result.status || 400).json({ error: result.error });
            return res.status(result.status || 200).json({ ok: true, duplicate: Boolean(result.duplicate) });
        } catch (err) {
            console.error('[INTEGRATIONS] incoming webhook failed:', err.message);
            return res.status(500).json({ error: 'Webhook processing failed.' });
        }
    });

    return app;
}

module.exports = { register, buildPageData, requireIntegrationPermission, publicHookUrl };
