// Diagnosing `401 bad_signature` on release registration.
//
// The failure has exactly two candidate causes and they are now separable
// without guessing:
//
//   1. the two sides hold DIFFERENT values  → `compare` names which entry to fix;
//   2. the wire format differs             → pinned byte-for-byte below.
//
// It is never the GitHub verification token: `GITHUB_TOKEN` authenticates the
// REST calls that verify a release tag/run, and plays no part in the HMAC over
// the registration request. These tests assert that separation explicitly so a
// future "fix" cannot conflate the two.
//
// Nothing here prints or asserts on a secret value: only variable names,
// endpoint names and 8-char SHA-256 fingerprints.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const run = promisify(execFile);
const secrets = require('../utils/deployment/secrets');
const { signRequest, verifyRequest } = require('../utils/deployment/auth');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { resolveDeploymentConfig } = require('../utils/deployment/config');

const CLI = path.join(__dirname, '..', 'scripts', 'deploy-control.js');
const CONTROL = 'control-secret-value-0123456789';
const OTHER = 'a-different-control-secret-01234';
const WEBHOOK = 'webhook-secret-value-0123456789';

async function cli(args, env = {}) {
    return run(process.execPath, [CLI, ...args], {
        env: { PATH: process.env.PATH, ...env },
    }).then(
        (out) => ({ code: 0, stdout: out.stdout, stderr: out.stderr }),
        (err) => ({ code: err.code, stdout: err.stdout || '', stderr: err.stderr || '' }),
    );
}

/** A receiver-shaped stub for `/deploy/identity` only (no signing anywhere). */
async function identityStub({
    nodeId = 'sn1', control, variable = 'DEPLOYMENT_CONTROL_SECRET', mode = 'dual_secret',
    legacy = false, algorithm = 'sha256:8',
} = {}) {
    const server = http.createServer((req, res) => {
        if (req.method === 'GET' && req.url === '/deploy/identity') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                nodeId,
                role: nodeId,
                credentialMode: mode,
                // A pre-#193 receiver omits fingerprintAlgorithm entirely; it
                // still publishes the fingerprint, which is what an operator
                // upgrading a fleet needs to read.
                ...(legacy ? {} : { fingerprintAlgorithm: algorithm }),
                controlSecretSource: variable,
                controlSecretPresent: Boolean(control),
                webhookSecretPresent: true,
                controlSecretFingerprint: control ? secrets.fingerprint(control) : null,
                webhookSecretFingerprint: secrets.fingerprint(WEBHOOK),
            }));
            return;
        }
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'not_found' }));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((resolve) => server.close(resolve)),
    };
}

function assertNoSecret(text) {
    for (const value of [CONTROL, OTHER, WEBHOOK]) {
        assert.equal(text.includes(value), false, 'no secret value may be printed');
    }
    assert.equal(/[0-9a-f]{64}/.test(text), false, 'no full hash may be printed');
}

// ── 1. Which secret signs registration ────────────────────────────────────

test('only DEPLOYMENT_CONTROL_SECRET signs registration; the webhook secret signs rollout', () => {
    const cfg = {
        ...resolveDeploymentConfig({
            DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
            DEPLOYMENT_CONTROL_SECRET: CONTROL, DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK,
        }),
        port: 0, bind: '127.0.0.1',
    };
    const receiver = createDeploymentReceiver({
        config: cfg,
        coordinator: {},
        store: { consumeNonce: async () => true, getRelease: async () => null, audit: async () => {} },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        verifyRelease: async () => ({ ok: true }),
    });
    return new Promise(async (resolve, reject) => {
        receiver.server.listen(0, '127.0.0.1', async () => {
            try {
                const { port } = receiver.server.address();
                const payload = await (await fetch(`http://127.0.0.1:${port}/deploy/identity`)).json();

                // The running process publishes the mapping, so the question is
                // answered by the node itself rather than by reading the code.
                assert.deepEqual(payload.signing.control.endpoints, ['POST /deploy/prepare', 'GET /deploy/release']);
                assert.equal(payload.signing.control.variable, 'DEPLOYMENT_CONTROL_SECRET');
                assert.deepEqual(payload.signing.rollout.endpoints, ['POST /deploy/approve', 'POST /deploy']);
                assert.equal(payload.signing.rollout.variable, 'DEPLOYMENT_WEBHOOK_SECRET');

                // In dual_secret mode the two fingerprints are different keys,
                // and the control one is the control variable's — not a fallback.
                assert.equal(payload.signing.control.fingerprint, secrets.fingerprint(CONTROL));
                assert.equal(payload.controlSecretSource, 'DEPLOYMENT_CONTROL_SECRET');
                assert.notEqual(payload.signing.control.fingerprint, payload.signing.rollout.fingerprint);

                // Registration accepts the control secret and rejects the deploy one.
                const controlHeaders = signRequest({ secret: CONTROL, body: '' }).headers;
                const accepted = await fetch(`http://127.0.0.1:${port}/deploy/release?releaseId=x`, { headers: controlHeaders });
                assert.equal(accepted.status, 404, 'signature accepted, release absent');

                const rolloutHeaders = signRequest({ secret: WEBHOOK, body: '' }).headers;
                const rejected = await fetch(`http://127.0.0.1:${port}/deploy/release?releaseId=x`, { headers: rolloutHeaders });
                assert.equal(rejected.status, 401);
                assert.equal((await rejected.json()).error, 'bad_signature');

                assertNoSecret(JSON.stringify(payload));
                await receiver.stop();
                resolve();
            } catch (err) {
                await receiver.stop();
                reject(err);
            }
        });
    });
});

test('the wire format is pinned: hex HMAC-SHA256 over timestamp\\nnonce\\nbody', () => {
    const body = JSON.stringify({ releaseId: 'rel-1', commitSha: 'f'.repeat(40) });
    const timestamp = String(Date.now());   // inside the receiver's freshness window
    const nonce = crypto.randomBytes(16).toString('hex');
    const signed = signRequest({ secret: `  ${CONTROL}\n`, body, timestamp, nonce });

    // An independent implementation of the documented construction, so a change
    // to either side shows up as a test failure rather than a production 401.
    const expected = crypto
        .createHmac('sha256', CONTROL)          // canonical key: trimmed
        .update(`${timestamp}\n${nonce}\n${body}`, 'utf8')
        .digest('hex');
    assert.equal(signed.signature, expected);
    assert.equal(/^[0-9a-f]{64}$/.test(signed.signature), true, 'lowercase hex of the 32-byte digest');
    assert.equal(signed.headers['x-primebot-signature'], expected);
    assert.equal(signed.headers['x-primebot-timestamp'], timestamp);
    assert.equal(signed.headers['x-primebot-nonce'], nonce);

    // The verifier recomputes exactly that and accepts it.
    const verified = verifyRequest({
        secret: CONTROL, body,
        timestamp: signed.headers['x-primebot-timestamp'],
        nonce: signed.headers['x-primebot-nonce'],
        signature: signed.headers['x-primebot-signature'],
    });
    assert.equal(verified.ok, true);

    // A body that differs by one byte is rejected — no JSON re-serialisation
    // sloppiness on either side.
    const tampered = verifyRequest({
        secret: CONTROL, body: `${body} `,
        timestamp, nonce, signature: signed.signature,
    });
    assert.equal(tampered.ok, false);
    assert.equal(tampered.reason, 'bad_signature');

    // A different secret is rejected even with a well-formed signature.
    const wrongKey = verifyRequest({ secret: OTHER, body, timestamp, nonce, signature: signed.signature });
    assert.equal(wrongKey.ok, false);
    assert.equal(wrongKey.reason, 'bad_signature');
});

// ── 2. The compare command ────────────────────────────────────────────────

test('compare: matching values report MATCH and exit 0', async () => {
    const node = await identityStub({ control: CONTROL });
    try {
        const out = await cli(['compare', '--url', node.url], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, new RegExp(`signing side .*fingerprint ${secrets.fingerprint(CONTROL)}`));
        assert.match(out.stdout, new RegExp(`receiver .*fingerprint ${secrets.fingerprint(CONTROL)}`));
        assert.match(out.stdout, /mode dual_secret/);
        assert.match(out.stdout, /verdict: MATCH/);
        assertNoSecret(out.stdout + out.stderr);
    } finally {
        await node.close();
    }
});

test('compare: a mismatch names the exact configuration entry to correct', async () => {
    const node = await identityStub({ control: CONTROL });
    try {
        // GitHub holds an older value; the node holds the current one.
        const out = await cli(['compare', '--url', node.url], { DEPLOYMENT_CONTROL_SECRET: OTHER });
        assert.notEqual(out.code, 0);
        assert.match(out.stdout + out.stderr, /MISMATCH/);
        assert.match(out.stderr, /set the REPOSITORY Actions secret DEPLOYMENT_CONTROL_SECRET to the value the node/);
        assert.match(out.stderr, /Settings -> Environments -> production/, 'names the shadowing entry to delete');
        assert.match(out.stderr, /Do NOT touch GITHUB_TOKEN/,
            'the verification token is not part of this credential');
        assert.match(out.stderr, /no fallback|never falls back|still falls back/);
        assertNoSecret(out.stdout + out.stderr);
    } finally {
        await node.close();
    }
});

test('compare: a receiver on an outdated fallback build is called out', async () => {
    const node = await identityStub({ control: WEBHOOK, variable: 'DEPLOYMENT_WEBHOOK_SECRET', mode: 'unconfigured' });
    try {
        const out = await cli(['compare', '--url', node.url], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
        assert.notEqual(out.code, 0);
        assert.match(out.stdout, /DEPLOYMENT_WEBHOOK_SECRET fingerprint [0-9a-f]{8}/);
        assert.match(out.stderr, /build that still falls back/);
        assertNoSecret(out.stdout + out.stderr);
    } finally {
        await node.close();
    }
});

test('compare: a job with no control secret fails before comparing', async () => {
    const node = await identityStub({ control: CONTROL });
    try {
        const out = await cli(['compare', '--url', node.url], {});
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /no usable DEPLOYMENT_CONTROL_SECRET/);
        assert.match(out.stderr, /REPOSITORY secret/, 'says where it must live');
        assertNoSecret(out.stdout + out.stderr);
    } finally {
        await node.close();
    }
});

test('compare: an unreachable receiver is reported, never invented', async () => {
    const out = await cli(['compare', '--url', 'http://127.0.0.1:1'], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
    assert.notEqual(out.code, 0);
    assert.match(out.stdout, /no identity \(unreachable/);
    assert.match(out.stderr, /no receiver to compare with/);
    assertNoSecret(out.stdout + out.stderr);
});

test('compare needs a target url instead of guessing one', async () => {
    const out = await cli(['compare'], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /compare needs --url/);
});

// ── 3. Mixed-version fleets (the upgrade case) ────────────────────────────

test('compare reads a receiver that predates the fingerprintAlgorithm field', async () => {
    // The production fleet ran a build without that field, and `compare` used to
    // treat it as "no identity" — blind on exactly the hosts being upgraded.
    const node = await identityStub({ control: OTHER, legacy: true });
    try {
        const out = await cli(['compare', '--url', node.url], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
        assert.notEqual(out.code, 0, 'still a mismatch, but now diagnosable');
        assert.match(out.stdout, /receiver .*\(sn1\).*fingerprint [0-9a-f]{8}/);
        assert.match(out.stdout, /pre-fingerprintAlgorithm build/);
        assert.match(out.stderr, /MISMATCH — this job signs with [0-9a-f]{8}/);
        assertNoSecret(out.stdout + out.stderr);
    } finally {
        await node.close();
    }
});

test('compare refuses a payload from a different fingerprint algorithm', async () => {
    // A future algorithm change must never look like a match (or a mismatch)
    // against a value hashed differently.
    const node = await identityStub({ control: CONTROL, algorithm: 'sha512:8' });
    try {
        const out = await cli(['compare', '--url', node.url], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
        assert.notEqual(out.code, 0);
        assert.match(out.stdout, /no identity/, 'not compared');
    } finally {
        await node.close();
    }
});

test('a webhook-fallback receiver is reported with its own fingerprint, not the control one', async () => {
    // The real sn2 case: no control secret on the node, so it verifies with the
    // deploy secret — a THIRD fingerprint in a fleet that should hold one.
    const node = await identityStub({ control: WEBHOOK, variable: 'DEPLOYMENT_WEBHOOK_SECRET', mode: 'webhook_fallback' });
    try {
        const out = await cli(['compare', '--url', node.url], { DEPLOYMENT_CONTROL_SECRET: CONTROL });
        assert.notEqual(out.code, 0);
        assert.match(out.stdout, /receiver .*DEPLOYMENT_WEBHOOK_SECRET fingerprint [0-9a-f]{8}/);
        assert.match(out.stdout, new RegExp(secrets.fingerprint(WEBHOOK)));
        assert.notEqual(secrets.fingerprint(WEBHOOK), secrets.fingerprint(CONTROL));
        assertNoSecret(out.stdout + out.stderr);
    } finally {
        await node.close();
    }
});
