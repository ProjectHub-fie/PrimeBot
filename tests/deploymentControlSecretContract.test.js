// The deployment-control credential contract.
//
// One explicit source of truth per capability, no fallback between them:
//
//   DEPLOYMENT_CONTROL_SECRET → /deploy/prepare, /deploy/release   (registration)
//   DEPLOYMENT_WEBHOOK_SECRET → /deploy/approve, /deploy           (rollout)
//
// The rule exists because the fallback made a broken node look configured: a
// receiver with no control secret silently verified registration with the deploy
// secret, and `/deploy/identity` then published THAT secret's fingerprint as the
// "control" fingerprint. An operator comparing it with GitHub saw a permanent
// mismatch that no restart and no rotation could ever clear — the value being
// reported was never the value they were changing.
//
// Everything here is checked without a live node: the config resolver, the real
// signing/verification pair, the real receiver over HTTP, and a static audit of
// the paths that must never hand the deploy secret to the control API.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { resolveDeploymentConfig } = require('../utils/deployment/config');
const secrets = require('../utils/deployment/secrets');
const { signRequest, verifyRequest } = require('../utils/deployment/auth');
const { createDeploymentReceiver, signedHeaders } = require('../utils/deployment/receiver');

const CONTROL = 'control-secret-value-0123456789';
const WEBHOOK = 'webhook-secret-value-0123456789';
const CONTROL_VAR = 'DEPLOYMENT_CONTROL_SECRET';
const WEBHOOK_VAR = 'DEPLOYMENT_WEBHOOK_SECRET';

function config(env = {}, extra = {}) {
    return {
        ...resolveDeploymentConfig({ DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', ...env }),
        port: 0,
        bind: '127.0.0.1',
        ...extra,
    };
}

function receiverWith(cfg) {
    return createDeploymentReceiver({
        config: cfg,
        coordinator: { status: async () => ({ state: null }), approve: async () => ({}) },
        // Minimal store: the credential layer is what is under test here.
        store: { consumeNonce: async () => true, getRelease: async () => null, audit: async () => {} },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        // Registration verification is stubbed: these tests are about the
        // credential layer, not about reaching GitHub.
        verifyRelease: async () => ({ ok: true }),
    });
}

async function post(port, route, body, secret) {
    const res = await fetch(`http://127.0.0.1:${port}${route}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...signedHeaders({ secret, body }) },
        body,
    });
    return { status: res.status, body: await res.json() };
}

// ── 1. One explicit source of truth ───────────────────────────────────────

test('the control secret resolves from exactly one variable', () => {
    const dual = secrets.resolveControlSecret({ [CONTROL_VAR]: CONTROL, [WEBHOOK_VAR]: WEBHOOK });
    assert.equal(dual.source, CONTROL_VAR);
    assert.equal(dual.value, CONTROL);
    assert.equal(dual.fallback, false);

    // The deploy secret is present and perfectly valid, and is still not used.
    const webhookOnly = secrets.resolveControlSecret({ [WEBHOOK_VAR]: WEBHOOK });
    assert.equal(webhookOnly.value, '');
    assert.equal(webhookOnly.source, CONTROL_VAR);
    assert.equal(webhookOnly.usable, false);
});

test('the config exposes one variable per capability and no shared field', () => {
    const cfg = config({ [CONTROL_VAR]: CONTROL, [WEBHOOK_VAR]: WEBHOOK });
    assert.equal(cfg.controlSecret, CONTROL);
    assert.equal(cfg.secret, WEBHOOK);
    assert.equal(cfg.controlSecretSource, CONTROL_VAR);
    assert.equal(cfg.secretSource, WEBHOOK_VAR);
    assert.equal(cfg.controlSecretFallback, undefined, 'the fallback flag is gone, not merely false');
    assert.equal(cfg.credentialMode, 'dual_secret');
});

// ── 2. Fingerprint: SHA-256 over the exact UTF-8 bytes ────────────────────

test('the fingerprint is the first 8 hex of SHA-256 over the exact UTF-8 bytes', () => {
    for (const value of [CONTROL, 'űnicode-sécret-value-0123456789', ' emoji-secret-🔐-0123456789 ']) {
        const canonical = value.trim();
        const expected = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 8);
        assert.equal(secrets.fingerprint(value), expected, `UTF-8 bytes of ${JSON.stringify(value)}`);
        // Byte-for-byte, not "utf8-ish": Buffer and the digest must agree.
        assert.equal(
            crypto.createHash('sha256').update(Buffer.from(canonical, 'utf8')).digest('hex').slice(0, 8),
            expected,
        );
    }
    assert.equal(secrets.fingerprint(CONTROL).length, 8);
    assert.equal(/^[0-9a-f]{8}$/.test(secrets.fingerprint(CONTROL)), true);
});

test('signing and verifying canonicalise identically, so the fingerprint describes the HMAC key', () => {
    // A trailing newline from a panel export must not change the key, and the
    // fingerprint must describe the same bytes the HMAC is computed over.
    const padded = `  ${CONTROL}\n`;
    const signed = signRequest({ secret: padded, body: '{"a":1}' });
    const verified = verifyRequest({
        secret: CONTROL,
        body: '{"a":1}',
        timestamp: signed.timestamp,
        nonce: signed.nonce,
        signature: signed.signature,
    });
    assert.equal(verified.ok, true);
    assert.equal(secrets.fingerprint(padded), secrets.fingerprint(CONTROL));
    assert.equal(secrets.fingerprint(padded), crypto.createHash('sha256').update(CONTROL, 'utf8').digest('hex').slice(0, 8));
});

// ── 3. Fail fast, never fall back ─────────────────────────────────────────

test('missing: the receiver refuses to start rather than borrow the deploy secret', () => {
    const missing = config({ [WEBHOOK_VAR]: WEBHOOK });
    assert.equal(missing.enabled, false, 'no receiver without a control secret');
    assert.equal(missing.controlSecret, '');
    assert.equal(missing.credentialMode, 'unconfigured');
    assert.ok(missing.problems.some((p) => new RegExp(`${CONTROL_VAR} is required`).test(p)));
    assert.deepEqual(missing.warnings, [], 'a missing required secret is a problem, not a warning');

    const blank = config({ [CONTROL_VAR]: '   ', [WEBHOOK_VAR]: WEBHOOK });
    assert.equal(blank.enabled, false);
    assert.equal(blank.controlSecret, '');

    const short = config({ [CONTROL_VAR]: 'short', [WEBHOOK_VAR]: WEBHOOK });
    assert.equal(short.enabled, false);
});

test('missing: registration cannot be signed with the deploy secret', async () => {
    const cfg = config({ [WEBHOOK_VAR]: WEBHOOK });
    // Even if a receiver were constructed from this config, /deploy/prepare is
    // unauthenticated-safe: it fails closed instead of accepting the webhook key.
    const receiver = receiverWith({ ...cfg, enabled: true, controlSecret: '' });
    await new Promise((resolve) => receiver.server.listen(0, '127.0.0.1', resolve));
    const { port } = receiver.server.address();
    try {
        const prepared = await post(port, '/deploy/prepare',
            JSON.stringify({ releaseId: 'rel-1', commitSha: 'a'.repeat(40) }), WEBHOOK);
        assert.equal(prepared.status, 401);
        assert.ok(['secret_unconfigured', 'bad_signature'].includes(prepared.body.error));
    } finally {
        await receiver.stop();
    }
});

// ── 4. Matching and mismatching ───────────────────────────────────────────

test('matching: the control secret authenticates the control API', async () => {
    const cfg = config({ [CONTROL_VAR]: CONTROL, [WEBHOOK_VAR]: WEBHOOK });
    const receiver = receiverWith(cfg);
    await new Promise((resolve) => receiver.server.listen(0, '127.0.0.1', resolve));
    const { port } = receiver.server.address();
    try {
        // `GET /deploy/release` is control-authenticated and read-only: a valid
        // signature reaches the store (404 release_not_prepared), an invalid one
        // never does (401 bad_signature). That isolates the credential layer
        // from the coordinator.
        const signed = signRequest({ secret: CONTROL, body: '' }).headers;
        const ok = await fetch(`http://127.0.0.1:${port}/deploy/release?releaseId=rel-1`, { headers: signed });
        assert.equal(ok.status, 404, 'signature accepted');
        assert.equal((await ok.json()).error, 'release_not_prepared');

        // The deploy secret must NOT authenticate the control API.
        const wrongHeaders = signRequest({ secret: WEBHOOK, body: '' }).headers;
        const wrong = await fetch(`http://127.0.0.1:${port}/deploy/release?releaseId=rel-1`, { headers: wrongHeaders });
        assert.equal(wrong.status, 401);
        assert.equal((await wrong.json()).error, 'bad_signature');
    } finally {
        await receiver.stop();
    }
});

test('mismatching: a wrong value is bad_signature, and the two variables stay separate', async () => {
    const cfg = config({ [CONTROL_VAR]: CONTROL, [WEBHOOK_VAR]: WEBHOOK });
    assert.notEqual(cfg.controlSecret, cfg.secret);

    // Identity publishes the CONTROL fingerprint only — never a fallback value.
    const body = await new Promise((resolve, reject) => {
        const receiver = receiverWith(cfg);
        receiver.server.listen(0, '127.0.0.1', async () => {
            try {
                const res = await fetch(`http://127.0.0.1:${receiver.server.address().port}/deploy/identity`);
                const payload = await res.json();
                await receiver.stop();
                resolve(payload);
            } catch (err) {
                reject(err);
            }
        });
    });
    assert.equal(body.controlSecretSource, CONTROL_VAR);
    assert.equal(body.controlSecretFingerprint, secrets.fingerprint(CONTROL));
    assert.equal(body.webhookSecretFingerprint, secrets.fingerprint(WEBHOOK));
    assert.notEqual(body.controlSecretFingerprint, body.webhookSecretFingerprint);
    assert.equal(body.credentialMode, 'dual_secret');
    // The payload is fingerprints and flags only.
    const serialized = JSON.stringify(body);
    assert.equal(serialized.includes(CONTROL), false);
    assert.equal(serialized.includes(WEBHOOK), false);
    assert.equal(/[0-9a-f]{64}/.test(serialized), false, 'no full hash');
});

// ── 5. Overridden secrets ─────────────────────────────────────────────────

test('overridden: the process environment wins over a dotenv file, and a blank one is not "set"', () => {
    const { auditSecretSources } = require('../utils/deployment/envSources');
    const os = require('node:os');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'primebot-contract-'));
    fs.writeFileSync(path.join(dir, '.env'), `${CONTROL_VAR}=from-dotenv-value-0123456789\n`);

    const fromEnv = auditSecretSources({ env: { [CONTROL_VAR]: CONTROL }, cwd: dir, name: CONTROL_VAR });
    assert.equal(fromEnv.effective.source, 'process.env (panel / parent process)');
    assert.equal(fromEnv.effective.fingerprint, secrets.fingerprint(CONTROL));
    assert.equal(fromEnv.conflicts[0].source, '.env', 'the shadowed file value is named');

    // DOTENV_CONFIG_OVERRIDE=true is the only way the file beats the panel, and
    // the audit reports that inverted precedence instead of hiding it.
    const inverted = auditSecretSources({
        env: { [CONTROL_VAR]: CONTROL, DOTENV_CONFIG_OVERRIDE: 'true' }, cwd: dir, name: CONTROL_VAR,
    });
    assert.equal(inverted.effective.source, '.env');
    assert.notEqual(inverted.effective.fingerprint, secrets.fingerprint(CONTROL));
    assert.equal(inverted.overrides.override, true);

    // A blank process value must not shadow a real file value silently: the
    // audit says the variable is blank AND reports what the file holds.
    const blankEnv = auditSecretSources({ env: { [CONTROL_VAR]: '  ' }, cwd: dir, name: CONTROL_VAR });
    assert.equal(blankEnv.processEnv.blank, true);
    assert.equal(blankEnv.effective.source, '.env');
});

test('overridden: a config built from the process environment uses that value, not the file', () => {
    // resolveDeploymentConfig reads only the map it is given, so it can never
    // read a dotenv file behind the caller's back.
    const cfg = config({ [CONTROL_VAR]: CONTROL });
    assert.equal(cfg.controlSecret, CONTROL);
    const source = fs.readFileSync(path.join(__dirname, '..', 'utils', 'deployment', 'config.js'), 'utf8');
    assert.equal(/dotenv|readFileSync|require\('fs'\)/.test(source), false,
        'the config resolver never touches the filesystem or dotenv');
});

// ── 6. Nothing can reintroduce the fallback ───────────────────────────────

test('no control-API code path can reach the deploy secret', () => {
    const files = [
        'utils/deployment/receiver.js',
        'utils/deployment/config.js',
        'utils/deployment/index.js',
        'scripts/deploy-control.js',
    ];
    for (const file of files) {
        const code = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
        assert.equal(/controlSecret\s*\|\|/.test(code), false, `${file} must not fall back from the control secret`);
        assert.equal(/fallbackVar/.test(code), false, `${file} must not ask for a fallback secret`);
    }

    // And the receiver verifies /deploy/prepare with `config.controlSecret` only:
    // holding the rollout credential must never register a release.
    const receiver = fs.readFileSync(path.join(__dirname, '..', 'utils', 'deployment', 'receiver.js'), 'utf8');
    const controlAuth = receiver.match(/authorize\(req, res, \[\{ variable: CONTROL_SECRET_VAR, value: config\.controlSecret \}\]\)/g) || [];
    assert.equal(controlAuth.length, 2, 'both control endpoints (/deploy/prepare, /deploy/release)');
    // The rollout endpoints take the control secret AND the deploy secret, so one
    // configured value can drive the whole pipeline. The permissive direction is
    // one-way: control → rollout yes, deploy → registration no.
    const rolloutAuth = receiver.match(/authorize\(req, res, rolloutCredentials\(\)\)/g) || [];
    assert.equal(rolloutAuth.length, 2, 'both rollout endpoints (/deploy, /deploy/approve)');
    const helper = receiver.match(/function rolloutCredentials\(\) \{([\s\S]*?)\n    \}/);
    assert.ok(helper, 'rolloutCredentials must exist');
    assert.match(helper[1], /CONTROL_SECRET_VAR/, 'rollout accepts the control secret');
    assert.match(helper[1], /WEBHOOK_SECRET_VAR/, 'and still accepts the deploy secret');
    // Each candidate is verified with its own value; no candidate can borrow
    // another's, and `authenticate` passes the value straight to verifyRequest.
    assert.match(receiver, /const attempt = authenticate\(req, body, candidate\.value\);/);
    assert.match(receiver, /function authenticate\(req, body, secret = config\.secret\) \{[\s\S]*?verifyRequest\(\{\s*secret,/);
});
