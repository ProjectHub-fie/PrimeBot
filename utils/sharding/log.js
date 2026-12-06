/**
 * Structured logging for the dynamic shard allocator.
 *
 * Every line is one `key=value` record so a hosting panel's log viewer (and
 * `grep`) can follow a single shard's life:
 *
 *   [SHARD:shard_reassigned] op=balance:sn1>sn2:2:7 cluster=sn2 shard=2 epoch=7 from=sn1 to=sn2
 *
 * Secrets never reach this module: the redactor drops any field whose key looks
 * like a credential, and values are single-line + length capped so a Discord
 * error body cannot break the log format.
 */

const SECRET_KEY = /(token|secret|password|passwd|auth|apikey|api_key|credential|dsn|url)/i;
const MAX_VALUE_LEN = 300;

function sanitizeValue(value) {
    if (value == null) return '-';
    if (typeof value === 'object') {
        try {
            value = JSON.stringify(value);
        } catch (_) {
            value = String(value);
        }
    }
    return String(value)
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, MAX_VALUE_LEN) || '-';
}

/**
 * Build one log line. `fields` are rendered in insertion order.
 * @param {string} event
 * @param {Record<string, any>} [fields]
 */
function formatShardLog(event, fields = {}) {
    const parts = [`[SHARD:${sanitizeValue(event)}]`];
    for (const [key, raw] of Object.entries(fields || {})) {
        if (raw === undefined) continue;
        if (SECRET_KEY.test(key) && !/^(from|to)$/i.test(key)) {
            parts.push(`${key}=<redacted>`);
            continue;
        }
        parts.push(`${key}=${sanitizeValue(raw)}`);
    }
    return parts.join(' ');
}

function createShardLogger(base = console) {
    const emit = (level, event, fields) => {
        const line = formatShardLog(event, fields);
        const fn = typeof base[level] === 'function' ? base[level].bind(base) : base.log.bind(base);
        try {
            fn(line);
        } catch (_) { /* logging must never throw */ }
    };
    return {
        event: (event, fields) => emit('log', event, fields),
        info: (event, fields) => emit('log', event, fields),
        warn: (event, fields) => emit('warn', event, fields),
        error: (event, fields) => emit('error', event, fields),
    };
}

/** A logger that discards everything (tests, disabled deployments). */
const NOOP_LOGGER = {
    event() {}, info() {}, warn() {}, error() {}, log() {},
};

module.exports = { formatShardLog, createShardLogger, NOOP_LOGGER, sanitizeValue };
