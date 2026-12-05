const crypto = require('crypto');

/**
 * Credential vault — AES-256-GCM.
 *
 * The master key comes from `INTEGRATION_ENCRYPTION_KEY` and is never written
 * to the database, a log line or an API response. Accepted forms:
 *   • 64 hex characters  (32 raw bytes)
 *   • base64 of 32 bytes
 *   • any other non-empty string, stretched with scrypt
 *
 * There is deliberately NO default production key: with the variable unset the
 * vault reports `isConfigured() === false` and every encrypt/decrypt call fails
 * closed, so a deployment can never silently store secrets under a well-known
 * key. Use `npm run integrations:keygen` (scripts/integration-keygen.js) to
 * generate one.
 *
 * Envelope format (versioned so a future rotation can be detected):
 *   v1.<iv base64>.<auth tag base64>.<ciphertext base64>
 *
 * The additional authenticated data binds the ciphertext to its owner
 * (integration + credential name), so a row copied onto a different credential
 * fails to decrypt instead of silently leaking.
 */

const ALGORITHM = 'aes-256-gcm';
const VERSION = 'v1';
const IV_BYTES = 12;
const KEY_BYTES = 32;
const SCRYPT_SALT = 'primebot.integration.vault.v1';

class VaultError extends Error {
    constructor(message, code = 'vault_error') {
        super(message);
        this.name = 'VaultError';
        this.code = code;
    }
}

let cachedKey = null;
let cachedRaw = null;

function parseKey(raw) {
    const value = String(raw || '').trim();
    if (!value) return null;
    if (/^[0-9a-fA-F]{64}$/.test(value)) {
        return Buffer.from(value, 'hex');
    }
    // base64 of exactly 32 bytes (43 chars + optional padding)
    if (/^[A-Za-z0-9+/]{43}=?$/.test(value)) {
        const buf = Buffer.from(value, 'base64');
        if (buf.length === KEY_BYTES) return buf;
    }
    // Passphrase: stretch deterministically. 32 bytes out.
    return crypto.scryptSync(value, SCRYPT_SALT, KEY_BYTES, { N: 16384, r: 8, p: 1 });
}

function getKey() {
    const raw = process.env.INTEGRATION_ENCRYPTION_KEY;
    if (!raw || !String(raw).trim()) return null;
    if (cachedKey && cachedRaw === raw) return cachedKey;
    const parsed = parseKey(raw);
    if (!parsed || parsed.length !== KEY_BYTES) return null;
    cachedKey = parsed;
    cachedRaw = raw;
    return cachedKey;
}

function isConfigured() {
    return getKey() !== null;
}

function requireKey() {
    const key = getKey();
    if (!key) {
        throw new VaultError(
            'The credential vault is not configured. Set INTEGRATION_ENCRYPTION_KEY on the deployment.',
            'vault_unconfigured'
        );
    }
    return key;
}

function contextString(context) {
    if (context == null) return 'primebot';
    if (typeof context === 'string') return context;
    return [context.integrationId, context.guildId, context.name]
        .filter((v) => v != null && v !== '')
        .map(String)
        .join(':');
}

/**
 * Encrypt a secret. Returns the versioned envelope string.
 * @param {string} plaintext
 * @param {string|object} [context] AAD binding (integration id / guild / name)
 */
function encryptSecret(plaintext, context = null) {
    const key = requireKey();
    const value = String(plaintext == null ? '' : plaintext);
    if (!value) throw new VaultError('Cannot store an empty secret.', 'empty_secret');
    const iv = crypto.randomBytes(IV_BYTES);
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(contextString(context), 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return [VERSION, iv.toString('base64'), tag.toString('base64'), ciphertext.toString('base64')].join('.');
}

/**
 * Decrypt an envelope. Throws VaultError on a malformed envelope, a wrong key
 * or a context mismatch — never returns partial plaintext.
 */
function decryptSecret(envelope, context = null) {
    const key = requireKey();
    const parts = String(envelope || '').split('.');
    if (parts.length !== 4 || parts[0] !== VERSION) {
        throw new VaultError('Unrecognised secret format.', 'bad_envelope');
    }
    const iv = Buffer.from(parts[1], 'base64');
    const tag = Buffer.from(parts[2], 'base64');
    const ciphertext = Buffer.from(parts[3], 'base64');
    if (iv.length !== IV_BYTES || tag.length !== 16) {
        throw new VaultError('Unrecognised secret format.', 'bad_envelope');
    }
    try {
        const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: 16 });
        decipher.setAAD(Buffer.from(contextString(context), 'utf8'));
        decipher.setAuthTag(tag);
        return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    } catch {
        throw new VaultError('The stored secret could not be decrypted with the configured key.', 'decrypt_failed');
    }
}

/**
 * Mask a secret for display. Never returns the full value: at most the last
 * four characters, and only for values long enough that the tail is not
 * itself a meaningful part of the secret.
 */
function maskSecret(value) {
    const s = String(value == null ? '' : value);
    if (!s) return '';
    if (s.length >= 12) return `••••••••${s.slice(-4)}`;
    if (s.length >= 6) return '••••••';
    return '••••';
}

/** Test helper — forget the memoized key (used when env changes mid-process). */
function resetKeyCache() {
    cachedKey = null;
    cachedRaw = null;
}

module.exports = {
    VaultError,
    isConfigured,
    encryptSecret,
    decryptSecret,
    maskSecret,
    resetKeyCache,
};
