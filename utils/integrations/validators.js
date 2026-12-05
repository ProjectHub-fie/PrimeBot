const {
    AUTH_TYPES,
    HTTP_METHODS,
    RESPONSE_FORMATS,
    EVENT_KEYS,
    WEBHOOK_DIRECTIONS,
    INCOMING_ACTIONS,
} = require('../../shared/integrationConstants');

/**
 * Pure validators for the Integration Hub.
 *
 * Nothing here touches the network or the database, so every rule is directly
 * testable. Validation is the security boundary: the dashboard is never
 * trusted to send a shape the server did not authorise.
 */

class ValidationError extends Error {
    constructor(message, code = 'invalid', field = null) {
        super(message);
        this.name = 'ValidationError';
        this.code = code;
        this.field = field;
        this.status = 400;
    }
}

const AUTH_KEYS = AUTH_TYPES.map((a) => a.key);

// Headers the caller may never set: they are transport-level and would let a
// request smuggle a different destination or break framing.
const FORBIDDEN_HEADERS = new Set([
    'host', 'content-length', 'transfer-encoding', 'connection', 'upgrade',
    'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'expect',
    'authorization', 'cookie', 'set-cookie',
]);

const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;

// Characters that are meaningless or dangerous when passed to a process as a
// single argv element. They are rejected even though the runner never uses a
// shell, so a future change to the runner cannot turn them into an injection.
const SHELL_META_RE = /[;&|`$<>\\"'*?~!#(){}\[\]]/;
const PATH_TRAVERSAL_RE = /(^|[\\/])\.\.([\\/]|$)/;

function str(value, { max = 500, field = 'value', allowEmpty = false } = {}) {
    const s = value == null ? '' : String(value);
    if (!allowEmpty && !s.trim()) throw new ValidationError(`${field} is required.`, 'required', field);
    if (s.length > max) throw new ValidationError(`${field} is too long (max ${max} characters).`, 'too_long', field);
    return s;
}

function normalizeName(value) {
    return str(value, { max: 120, field: 'Name' }).trim();
}

function normalizeMethod(value, fallback = 'GET') {
    const method = String(value || fallback).toUpperCase();
    if (!HTTP_METHODS.includes(method)) {
        throw new ValidationError(`Method must be one of ${HTTP_METHODS.join(', ')}.`, 'bad_method', 'method');
    }
    return method;
}

function normalizePath(value) {
    let path = String(value == null ? '' : value).trim();
    if (!path) return '';
    if (path.length > 1024) throw new ValidationError('Endpoint path is too long.', 'too_long', 'path');
    if (/^[a-z]+:\/\//i.test(path)) {
        throw new ValidationError('Use the base URL field for the host; the path must be relative.', 'absolute_path', 'path');
    }
    if (PATH_TRAVERSAL_RE.test(path)) {
        throw new ValidationError('Path traversal segments are not allowed.', 'path_traversal', 'path');
    }
    if (!path.startsWith('/')) path = `/${path}`;
    return path;
}

function normalizeHeaders(input) {
    const out = {};
    if (input == null) return out;
    if (typeof input !== 'object' || Array.isArray(input)) {
        throw new ValidationError('Headers must be an object of name/value pairs.', 'bad_headers', 'headers');
    }
    const entries = Object.entries(input);
    if (entries.length > 25) throw new ValidationError('Too many headers (max 25).', 'too_many_headers', 'headers');
    for (const [rawName, rawValue] of entries) {
        const name = String(rawName).trim();
        if (!HEADER_NAME_RE.test(name)) {
            throw new ValidationError(`"${name}" is not a valid header name.`, 'bad_header_name', 'headers');
        }
        if (FORBIDDEN_HEADERS.has(name.toLowerCase())) {
            throw new ValidationError(`The "${name}" header cannot be set here.`, 'forbidden_header', 'headers');
        }
        const value = String(rawValue == null ? '' : rawValue);
        if (value.length > 1024) throw new ValidationError(`Header "${name}" is too long.`, 'too_long', 'headers');
        if (/[\r\n\0]/.test(value)) {
            throw new ValidationError(`Header "${name}" contains illegal characters.`, 'bad_header_value', 'headers');
        }
        out[name] = value;
    }
    return out;
}

function normalizeQuery(input) {
    const out = {};
    if (input == null) return out;
    if (typeof input !== 'object' || Array.isArray(input)) {
        throw new ValidationError('Query parameters must be an object.', 'bad_query', 'query');
    }
    const entries = Object.entries(input);
    if (entries.length > 30) throw new ValidationError('Too many query parameters (max 30).', 'too_many_query', 'query');
    for (const [rawKey, rawValue] of entries) {
        const key = String(rawKey).trim();
        if (!key || key.length > 80) throw new ValidationError('Invalid query parameter name.', 'bad_query', 'query');
        if (rawValue == null) continue;
        if (typeof rawValue === 'object') {
            throw new ValidationError(`Query parameter "${key}" must be a string or number.`, 'bad_query', 'query');
        }
        const value = String(rawValue);
        if (value.length > 1024) throw new ValidationError(`Query parameter "${key}" is too long.`, 'too_long', 'query');
        out[key] = value;
    }
    return out;
}

function normalizeBody(value, method) {
    if (value == null || value === '') return null;
    const body = String(value);
    if (body.length > 16 * 1024) throw new ValidationError('Request body is too large (max 16 KB).', 'too_large', 'body');
    if (method === 'GET' || method === 'DELETE') {
        // DELETE may carry a body, GET may not.
        if (method === 'GET') throw new ValidationError('GET requests cannot carry a body.', 'body_not_allowed', 'body');
    }
    return body;
}

function normalizeTimeout(value, { limits }) {
    if (value == null || value === '') return null;
    const n = parseInt(value, 10);
    if (!Number.isInteger(n) || n < 1000 || n > 60000) {
        throw new ValidationError('Timeout must be between 1000 and 60000 ms.', 'bad_timeout', 'timeoutMs');
    }
    return Math.min(n, Math.max(1000, limits.defaultTimeoutMs * 4));
}

/**
 * Validate a saved endpoint definition.
 * @returns normalized endpoint object (safe to persist)
 */
function normalizeEndpoint(input = {}, { limits }) {
    const method = normalizeMethod(input.method);
    return {
        name: normalizeName(input.name),
        method,
        path: normalizePath(input.path),
        headers: normalizeHeaders(input.headers),
        query: normalizeQuery(input.query),
        body: normalizeBody(input.body, method),
        authType: AUTH_KEYS.includes(String(input.authType)) || input.authType === 'inherit'
            ? String(input.authType)
            : 'inherit',
        timeoutMs: normalizeTimeout(input.timeoutMs, { limits }),
        expectedFormat: RESPONSE_FORMATS.includes(String(input.expectedFormat)) ? String(input.expectedFormat) : 'json',
        enabled: input.enabled !== false,
    };
}

/** Validate an ad-hoc test request (not persisted). */
function normalizeTestRequest(input = {}, { limits }) {
    const base = normalizeEndpoint({ ...input, name: input.name || 'test' }, { limits });
    return base;
}

/**
 * Build authentication headers from decrypted secret material.
 * The secret values are used in memory only and never echoed back.
 */
function buildAuthHeaders(authType, secrets = {}) {
    const headers = {};
    const type = String(authType || 'none');
    if (type === 'none' || type === 'inherit') return headers;
    if (type === 'api_key') {
        const headerName = String(secrets.apiKeyHeader || 'X-API-Key').trim();
        if (!HEADER_NAME_RE.test(headerName) || FORBIDDEN_HEADERS.has(headerName.toLowerCase())) {
            throw new ValidationError('Invalid API key header name.', 'bad_header_name', 'apiKeyHeader');
        }
        const key = String(secrets.apiKey || '');
        if (!key) throw new ValidationError('An API key is required for this integration.', 'missing_credential', 'apiKey');
        headers[headerName] = key;
        return headers;
    }
    if (type === 'bearer') {
        const token = String(secrets.token || '');
        if (!token) throw new ValidationError('A bearer token is required for this integration.', 'missing_credential', 'token');
        headers.Authorization = `Bearer ${token}`;
        return headers;
    }
    if (type === 'basic') {
        const username = String(secrets.username || '');
        const password = String(secrets.password || '');
        if (!username) throw new ValidationError('A username is required for basic authentication.', 'missing_credential', 'username');
        headers.Authorization = `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`;
        return headers;
    }
    if (type === 'custom_headers') {
        return normalizeHeaders(secrets.headers || {});
    }
    throw new ValidationError('Unknown authentication type.', 'bad_auth', 'authType');
}

function normalizeWebhook(input = {}, { direction }) {
    const dir = String(direction || input.direction || '');
    if (!WEBHOOK_DIRECTIONS.includes(dir)) {
        throw new ValidationError('Webhook direction must be incoming or outgoing.', 'bad_direction', 'direction');
    }
    const out = {
        direction: dir,
        name: normalizeName(input.name),
        enabled: input.enabled !== false,
    };
    if (dir === 'outgoing') {
        if (!EVENT_KEYS.includes(String(input.eventType))) {
            throw new ValidationError('Choose an event PrimeBot actually emits.', 'bad_event', 'eventType');
        }
        out.eventType = String(input.eventType);
        out.url = str(input.url, { max: 2048, field: 'Webhook URL' }).trim();
        out.headers = normalizeHeaders(input.headers);
        if (input.template != null && typeof input.template === 'object') {
            const json = JSON.stringify(input.template);
            if (json.length > 8000) throw new ValidationError('The payload template is too large.', 'too_large', 'template');
            out.template = input.template;
        } else {
            out.template = {};
        }
    } else {
        const action = INCOMING_ACTIONS.some((a) => a.key === input.action) ? String(input.action) : 'store';
        out.action = action;
        out.eventType = EVENT_KEYS.includes(String(input.eventType)) ? String(input.eventType) : 'incoming.webhook';
        if (action === 'discord_message') {
            const channelId = String(input.channelId || '').trim();
            if (!/^\d{17,20}$/.test(channelId)) {
                throw new ValidationError('Choose a valid Discord channel for this webhook.', 'bad_channel', 'channelId');
            }
            out.channelId = channelId;
        }
    }
    return out;
}

/**
 * Validate one supplied shell argument against its declared schema.
 * Returns the normalized value (always a string for spawn argv).
 */
function validateArgValue(spec, rawValue) {
    const name = spec && spec.name;
    if (!name) throw new ValidationError('Argument schema entry has no name.', 'bad_schema');
    const required = spec.required !== false;
    const missing = rawValue == null || rawValue === '';
    if (missing) {
        if (required) throw new ValidationError(`"${name}" is required.`, 'required', name);
        return null;
    }
    const type = spec.type || 'string';
    if (type === 'integer') {
        const n = Number(rawValue);
        if (!Number.isInteger(n)) throw new ValidationError(`"${name}" must be a whole number.`, 'bad_type', name);
        if (spec.min != null && n < Number(spec.min)) throw new ValidationError(`"${name}" must be at least ${spec.min}.`, 'out_of_range', name);
        if (spec.max != null && n > Number(spec.max)) throw new ValidationError(`"${name}" must be at most ${spec.max}.`, 'out_of_range', name);
        return String(n);
    }
    const value = String(rawValue);
    const maxLength = Number(spec.maxLength) > 0 ? Number(spec.maxLength) : 120;
    if (value.length > maxLength) throw new ValidationError(`"${name}" is too long (max ${maxLength}).`, 'too_long', name);
    if (type === 'enum') {
        const allowed = Array.isArray(spec.enum) ? spec.enum.map(String) : [];
        if (!allowed.includes(value)) {
            throw new ValidationError(`"${name}" must be one of: ${allowed.join(', ')}.`, 'bad_enum', name);
        }
        return value;
    }
    if (spec.pattern) {
        let re;
        try {
            re = new RegExp(String(spec.pattern));
        } catch {
            throw new ValidationError(`"${name}" has an invalid validation pattern.`, 'bad_schema', name);
        }
        if (!re.test(value)) throw new ValidationError(`"${name}" does not match the required format.`, 'bad_pattern', name);
    }
    if (!spec.allowUnsafeChars) {
        if (SHELL_META_RE.test(value)) {
            throw new ValidationError(`"${name}" contains characters that are not allowed.`, 'unsafe_chars', name);
        }
        if (PATH_TRAVERSAL_RE.test(value)) {
            throw new ValidationError(`"${name}" must not contain path traversal.`, 'path_traversal', name);
        }
    }
    return value;
}

/**
 * Validate every supplied argument and return an argv-ready object.
 * Unknown arguments are rejected (never silently ignored).
 */
function validateArgs(specs, provided = {}) {
    const schema = Array.isArray(specs) ? specs : [];
    const known = new Set(schema.map((s) => s && s.name).filter(Boolean));
    for (const key of Object.keys(provided || {})) {
        if (!known.has(key)) {
            throw new ValidationError(`Unknown argument "${key}".`, 'unknown_arg', key);
        }
    }
    const out = {};
    for (const spec of schema) {
        if (!spec || !spec.name) continue;
        const value = validateArgValue(spec, provided ? provided[spec.name] : undefined);
        if (value != null) out[spec.name] = value;
    }
    return out;
}

module.exports = {
    ValidationError,
    AUTH_KEYS,
    FORBIDDEN_HEADERS,
    SHELL_META_RE,
    normalizeEndpoint,
    normalizeTestRequest,
    normalizeName,
    normalizeWebhook,
    normalizeHeaders,
    normalizeQuery,
    normalizePath,
    normalizeMethod,
    buildAuthHeaders,
    validateArgValue,
    validateArgs,
};
