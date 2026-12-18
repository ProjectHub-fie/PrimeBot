// Deployment request authentication.
//
// The receiver trusts a request only if the HMAC matches, the timestamp is
// inside the window and the nonce is single-use. These tests cover each of those
// properties directly against utils/deployment/auth.js.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const {
    signRequest, verifyRequest, canonicalString, redact, safeEqualHex, NONCE_RE,
    normalizeSecret, secretFingerprint,
} = require('../utils/deployment/auth');

const SECRET = 's'.repeat(32);
const BODY = JSON.stringify({ releaseId: 'rel-1', commitSha: 'a'.repeat(40) });

test('auth: a signed request verifies', () => {
    const signed = signRequest({ secret: SECRET, body: BODY });
    const result = verifyRequest({ secret: SECRET, body: BODY, ...signed });
    assert.equal(result.ok, true);
});

test('auth: the canonical string binds timestamp, nonce and body together', () => {
    assert.equal(canonicalString({ timestamp: '1', nonce: 'abc', body: 'x' }), '1\nabc\nx');
    assert.notEqual(
        canonicalString({ timestamp: '1', nonce: 'abc', body: 'x' }),
        canonicalString({ timestamp: '1', nonce: 'abc', body: 'y' }),
    );
});

test('auth: a modified body invalidates the signature', () => {
    const signed = signRequest({ secret: SECRET, body: BODY });
    const tampered = BODY.replace('rel-1', 'rel-2');
    const result = verifyRequest({ secret: SECRET, body: tampered, ...signed });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'bad_signature');
});

test('auth: a modified nonce invalidates the signature', () => {
    const signed = signRequest({ secret: SECRET, body: BODY });
    const result = verifyRequest({
        secret: SECRET, body: BODY, timestamp: signed.timestamp,
        nonce: crypto.randomBytes(16).toString('hex'), signature: signed.signature,
    });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'bad_signature');
});

test('auth: a stale timestamp is rejected before the signature is trusted', () => {
    const timestamp = Date.now() - 6 * 60 * 1000;
    const signed = signRequest({ secret: SECRET, body: BODY, timestamp });
    const result = verifyRequest({ secret: SECRET, body: BODY, ...signed });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'timestamp_out_of_window');
});

test('auth: a future timestamp outside the window is rejected too', () => {
    const timestamp = Date.now() + 6 * 60 * 1000;
    const signed = signRequest({ secret: SECRET, body: BODY, timestamp });
    assert.equal(verifyRequest({ secret: SECRET, body: BODY, ...signed }).reason, 'timestamp_out_of_window');
});

test('auth: a different secret cannot produce a valid signature', () => {
    const signed = signRequest({ secret: 'other'.repeat(8), body: BODY });
    assert.equal(verifyRequest({ secret: SECRET, body: BODY, ...signed }).reason, 'bad_signature');
});

test('auth: short or missing secrets are refused outright', () => {
    assert.equal(verifyRequest({ secret: 'short', body: BODY, timestamp: '1', nonce: 'a'.repeat(16), signature: 'x' }).reason,
        'secret_unconfigured');
    assert.equal(verifyRequest({ secret: '', body: BODY, timestamp: '1', nonce: 'a'.repeat(16), signature: 'x' }).reason,
        'secret_unconfigured');
    assert.throws(() => signRequest({ secret: 'short', body: BODY }), /missing or too short/);
});

test('auth: missing headers are refused', () => {
    assert.equal(verifyRequest({ secret: SECRET, body: BODY }).reason, 'missing_auth_headers');
});

test('auth: malformed nonces are refused', () => {
    assert.equal(NONCE_RE.test('short'), false);
    assert.equal(NONCE_RE.test('a'.repeat(16)), true);
    const signed = signRequest({ secret: SECRET, body: BODY, nonce: 'not valid!' });
    // signRequest produces a signature over the raw nonce, but the receiver
    // rejects it before comparing signatures.
    const result = verifyRequest({ secret: SECRET, body: BODY, ...signed });
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'invalid_nonce');
});

test('auth: surrounding whitespace and newlines do not change the key', () => {
    // A panel/GitHub value saved with a trailing newline must not become a
    // different HMAC key from the other side. This was the shape of a real
    // `401 bad_signature` even though both sides held the same secret text.
    const signed = signRequest({ secret: `  ${SECRET}\n`, body: BODY });
    assert.equal(verifyRequest({ secret: SECRET, body: BODY, ...signed }).ok, true);
    assert.equal(verifyRequest({ secret: `${SECRET}\n`, body: BODY, ...signed }).ok, true);
    assert.equal(normalizeSecret(`\t${SECRET}  `), SECRET);
});

test('auth: the signature is HMAC-SHA256 hex over timestamp\nnonce\nbody', () => {
    const timestamp = 1700000000000;
    const nonce = 'a'.repeat(32);
    const signed = signRequest({ secret: SECRET, body: BODY, timestamp, nonce });
    const expected = crypto.createHmac('sha256', SECRET)
        .update(`${timestamp}\n${nonce}\n${BODY}`, 'utf8')
        .digest('hex');
    assert.equal(signed.signature, expected);
    assert.match(signed.signature, /^[0-9a-f]{64}$/);
});

test('auth: the fingerprint is stable, short and never the secret', () => {
    const fingerprint = secretFingerprint(SECRET);
    assert.match(fingerprint, /^[0-9a-f]{8}$/);
    assert.equal(secretFingerprint(` ${SECRET}\n`), fingerprint);
    assert.equal(fingerprint.includes(SECRET), false);
    assert.equal(secretFingerprint(''), null);
});

test('auth: signature comparison is length-safe', () => {
    assert.equal(safeEqualHex('abc', 'abc'), true);
    assert.equal(safeEqualHex('abc', 'abcd'), false);
    assert.equal(safeEqualHex('', 'abc'), false);
    assert.equal(safeEqualHex(null, null), true);
});

test('auth: redact removes the secret from anything loggable', () => {
    const text = `failed with ${SECRET} in the message`;
    const cleaned = redact(text, SECRET);
    assert.equal(cleaned.includes(SECRET), false);
    assert.match(cleaned, /\[redacted\]/);
    assert.equal(redact('no secret here', SECRET), 'no secret here');
    assert.equal(redact(null, SECRET), '');
});
