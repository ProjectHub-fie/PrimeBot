/**
 * Request authentication for the deployment receiver.
 *
 * HMAC-SHA256 over `timestamp\nnonce\nbody`, compared in constant time, inside a
 * bounded time window, with a single-use nonce. That combination gives:
 * authenticity (only the holder of the shared secret can sign), freshness
 * (a captured request expires) and replay protection (a captured request can
 * only be used once).
 *
 * The secret itself is never logged: `redact()` scrubs it from anything this
 * module hands back to a caller that might print it.
 */

const crypto = require('crypto');

const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const MIN_SECRET_LENGTH = 16;

/**
 * Secrets are opaque, but a value saved in a hosting panel or a GitHub secret
 * can pick up a trailing newline. The receiver already trims its configured
 * value (config.firstNonBlank); trimming here too makes both sides derive the
 * same key instead of returning a misleading `bad_signature`.
 */
function normalizeSecret(value) {
    return String(value == null ? '' : value).trim();
}

/** A non-reversible, log-safe identifier for a secret (never the secret). */
function secretFingerprint(value) {
    const normalized = normalizeSecret(value);
    if (!normalized) return null;
    return crypto.createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 8);
}

function canonicalString({ timestamp, nonce, body }) {
    return `${timestamp}\n${nonce}\n${body == null ? '' : String(body)}`;
}

function hmac(secret, payload) {
    return crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
}

/** Build the headers a caller must send for `body`. */
function signRequest({ secret, body = '', timestamp = Date.now(), nonce = crypto.randomBytes(16).toString('hex') }) {
    const key = normalizeSecret(secret);
    if (!key || key.length < MIN_SECRET_LENGTH) {
        throw new Error('deployment secret is missing or too short');
    }
    const ts = String(timestamp);
    const signature = hmac(key, canonicalString({ timestamp: ts, nonce, body }));
    return {
        timestamp: ts,
        nonce,
        signature,
        headers: {
            'x-primebot-timestamp': ts,
            'x-primebot-nonce': nonce,
            'x-primebot-signature': signature,
        },
    };
}

function safeEqualHex(a, b) {
    const left = Buffer.from(String(a || ''), 'utf8');
    const right = Buffer.from(String(b || ''), 'utf8');
    // timingSafeEqual throws on length mismatch, which would itself leak the
    // length; compare fixed-size digests instead.
    const la = crypto.createHash('sha256').update(left).digest();
    const lb = crypto.createHash('sha256').update(right).digest();
    return crypto.timingSafeEqual(la, lb) && left.length === right.length;
}

/**
 * Verify signature + freshness. Replay (nonce reuse) is checked separately
 * against the database, because it must survive process restarts.
 * @returns {{ ok: boolean, reason?: string, timestamp?: number, nonce?: string }}
 */
function verifyRequest({ secret, timestamp, nonce, body = '', signature, windowMs = 5 * 60 * 1000, now = Date.now() }) {
    const key = normalizeSecret(secret);
    if (!key || key.length < MIN_SECRET_LENGTH) return { ok: false, reason: 'secret_unconfigured' };
    if (!timestamp || !nonce || !signature) return { ok: false, reason: 'missing_auth_headers' };
    if (!NONCE_RE.test(String(nonce))) return { ok: false, reason: 'invalid_nonce' };
    const ts = Number(timestamp);
    if (!Number.isFinite(ts)) return { ok: false, reason: 'invalid_timestamp' };
    if (Math.abs(now - ts) > windowMs) return { ok: false, reason: 'timestamp_out_of_window' };
    const expected = hmac(key, canonicalString({ timestamp: String(timestamp), nonce, body }));
    if (!safeEqualHex(expected, signature)) return { ok: false, reason: 'bad_signature' };
    return { ok: true, timestamp: ts, nonce: String(nonce) };
}

/** Remove the secret from text that is about to be logged or returned. */
function redact(text, secret) {
    const value = String(text == null ? '' : text);
    const needle = normalizeSecret(secret);
    if (needle.length < 4) return value;
    return value.split(needle).join('[redacted]');
}

module.exports = {
    signRequest, verifyRequest, canonicalString, redact, safeEqualHex,
    normalizeSecret, secretFingerprint, MIN_SECRET_LENGTH, NONCE_RE,
};
