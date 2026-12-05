/**
 * Integration Hub — shared catalogs and limits.
 *
 * Single source of truth for the bot, the dashboard renderer, the API routes
 * and the tests. Nothing here is secret: it is metadata only.
 */

const INTEGRATION_KINDS = ['official', 'custom'];

const AUTH_TYPES = [
    { key: 'none', label: 'No authentication' },
    { key: 'api_key', label: 'API key (header)' },
    { key: 'bearer', label: 'Bearer token' },
    { key: 'basic', label: 'Basic authentication' },
    { key: 'custom_headers', label: 'Custom headers' },
];

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

const RESPONSE_FORMATS = ['json', 'text'];

// Only events PrimeBot actually receives or generates. Never advertise an event
// the bot cannot emit.
const EVENT_TYPES = [
    { key: 'member.joined', label: 'Member joined', description: 'A member joined the server.' },
    { key: 'member.left', label: 'Member left', description: 'A member left or was removed from the server.' },
    { key: 'moderation.warning', label: 'Moderation warning', description: 'A member received a warning (manual or automod).' },
    { key: 'moderation.ban', label: 'Moderation ban', description: 'A member was banned.' },
    { key: 'ticket.created', label: 'Ticket created', description: 'A ticket was opened from a panel.' },
    { key: 'ticket.closed', label: 'Ticket closed', description: 'A ticket was closed.' },
    { key: 'giveaway.ended', label: 'Giveaway ended', description: 'A live giveaway ended and winners were drawn.' },
    { key: 'server.security_alert', label: 'Security alert', description: 'Anti-Nuke raised a security alert.' },
];

const EVENT_KEYS = EVENT_TYPES.map((e) => e.key);

// Dashboard/API permission keys. Guild administrators already pass
// requireGuildAdmin; this matrix is defence in depth and can restrict an
// individual capability (e.g. shell execution) without removing the tab.
const PERMISSIONS = [
    { key: 'read', label: 'View integrations', description: 'See integration status, endpoints and settings.' },
    { key: 'execute', label: 'Execute API actions', description: 'Run approved API requests and official provider actions.' },
    { key: 'manage', label: 'Manage integrations', description: 'Create, edit and delete integrations and credentials.' },
    { key: 'webhooks', label: 'Manage webhooks', description: 'Create, edit and delete incoming and outgoing webhooks.' },
    { key: 'logs', label: 'View logs', description: 'View execution history, request logs and usage.' },
    { key: 'shell', label: 'Run shell commands', description: 'Execute owner-approved command templates.' },
];

const PERMISSION_KEYS = PERMISSIONS.map((p) => p.key);

function intEnv(name, fallback) {
    const raw = parseInt(process.env[name], 10);
    return Number.isFinite(raw) && raw > 0 ? raw : fallback;
}

/**
 * Abuse-prevention limits. These are initial defaults, not architectural
 * limits — every one is overridable by the bot owner through the environment.
 */
function getLimits() {
    return {
        maxIntegrationsPerGuild: intEnv('INTEGRATION_MAX_PER_GUILD', 10),
        maxEndpointsPerIntegration: intEnv('INTEGRATION_MAX_ENDPOINTS', 20),
        maxWebhooksPerGuild: intEnv('INTEGRATION_MAX_WEBHOOKS', 20),
        defaultTimeoutMs: intEnv('INTEGRATION_TIMEOUT_MS', 15000),
        maxResponseBytes: intEnv('INTEGRATION_MAX_RESPONSE_BYTES', 1024 * 1024),
        concurrentPerGuild: intEnv('INTEGRATION_MAX_CONCURRENT', 3),
        maxRetries: intEnv('INTEGRATION_MAX_RETRIES', 3),
        maxWebhookPayloadBytes: intEnv('INTEGRATION_MAX_WEBHOOK_PAYLOAD', 256 * 1024),
        rateLimitPerMinute: intEnv('INTEGRATION_RATE_LIMIT_PER_MINUTE', 60),
        shellMaxTimeoutMs: intEnv('INTEGRATION_SHELL_MAX_TIMEOUT_MS', 30000),
        shellMaxOutputBytes: intEnv('INTEGRATION_SHELL_MAX_OUTPUT_BYTES', 64 * 1024),
        retentionDays: intEnv('INTEGRATION_RETENTION_DAYS', 30),
    };
}

const DEFAULT_PERMISSIONS = {
    read: true,
    execute: true,
    manage: true,
    webhooks: true,
    logs: true,
    shell: true,
};

const WEBHOOK_DIRECTIONS = ['incoming', 'outgoing'];

// Incoming webhook actions: what PrimeBot does with a validated payload.
const INCOMING_ACTIONS = [
    { key: 'store', label: 'Record event only' },
    { key: 'discord_message', label: 'Post to a Discord channel' },
];

const DEFAULT_OUTGOING_TEMPLATE = {
    // A plain object template. Values containing `{event}`, `{guildId}`,
    // `{timestamp}` or `{payload.<path>}` are substituted.
    event: '{event}',
    guildId: '{guildId}',
    timestamp: '{timestamp}',
    data: '{payload}',
};

const SIGNATURE_HEADER = 'x-primebot-signature';
const SIGNATURE_TIMESTAMP_HEADER = 'x-primebot-timestamp';

module.exports = {
    INTEGRATION_KINDS,
    AUTH_TYPES,
    HTTP_METHODS,
    RESPONSE_FORMATS,
    EVENT_TYPES,
    EVENT_KEYS,
    PERMISSIONS,
    PERMISSION_KEYS,
    DEFAULT_PERMISSIONS,
    WEBHOOK_DIRECTIONS,
    INCOMING_ACTIONS,
    DEFAULT_OUTGOING_TEMPLATE,
    SIGNATURE_HEADER,
    SIGNATURE_TIMESTAMP_HEADER,
    getLimits,
};
