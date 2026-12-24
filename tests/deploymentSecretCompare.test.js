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
const { signRequest, verifyRequest, redact } = require('../utils/deployment/auth');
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

test('registration is control-only; the rollout accepts the control secret and the deploy secret', () => {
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
                assert.match(payload.signing.rollout.variable, /DEPLOYMENT_CONTROL_SECRET/);
                assert.match(payload.signing.rollout.variable, /DEPLOYMENT_WEBHOOK_SECRET/);

                // In dual_secret mode the two fingerprints are different keys,
                // and the control one is the control variable's — not a fallback.
                assert.equal(payload.signing.control.fingerprint, secrets.fingerprint(CONTROL));
                assert.equal(payload.controlSecretSource, 'DEPLOYMENT_CONTROL_SECRET');
                const rolloutFingerprints = Object.fromEntries(
                    payload.signing.rollout.fingerprints.map((f) => [f.variable, f.fingerprint]),
                );
                assert.equal(rolloutFingerprints.DEPLOYMENT_CONTROL_SECRET, secrets.fingerprint(CONTROL));
                assert.equal(rolloutFingerprints.DEPLOYMENT_WEBHOOK_SECRET, secrets.fingerprint(WEBHOOK));
                assert.notEqual(secrets.fingerprint(CONTROL), secrets.fingerprint(WEBHOOK));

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

// ── 4. The rollout credential is checked separately ───────────────────────

test('check-secret --webhook probes the approve path', async () => {
    // Registration succeeding proves nothing about the rollout, so the deploy
    // credential can be checked on its own before an approval is attempted.
    const cfg = {
        ...resolveDeploymentConfig({
            DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
            DEPLOYMENT_CONTROL_SECRET: CONTROL, DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK,
        }),
        port: 0, bind: '127.0.0.1',
    };
    let approved = 0;
    const receiver = createDeploymentReceiver({
        config: cfg,
        coordinator: { recordApproval: async () => { approved += 1; return {}; } },
        store: { consumeNonce: async () => true, getRelease: async () => null, audit: async () => {} },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        verifyRelease: async () => ({ ok: true }),
    });
    await new Promise((resolve) => receiver.server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${receiver.server.address().port}`;
    try {
        const ok = await cli(['check-secret', '--webhook', '--url', url], { DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK });
        assert.equal(ok.code, 0, ok.stderr);
        assert.match(ok.stdout, /DEPLOYMENT_WEBHOOK_SECRET matches/);

        // A value neither endpoint accepts is a real mismatch.
        const wrong = await cli(['check-secret', '--webhook', '--url', url], {
            DEPLOYMENT_WEBHOOK_SECRET: 'neither-endpoint-accepts-this-value',
        });
        assert.notEqual(wrong.code, 0);
        assert.match(wrong.stdout, /DEPLOYMENT_WEBHOOK_SECRET does NOT match/);

        const missing = await cli(['check-secret', '--webhook', '--url', url], {});
        assert.notEqual(missing.code, 0);
        assert.match(missing.stderr, /DEPLOYMENT_WEBHOOK_SECRET is missing or shorter than 16 characters/);

        // Nothing was approved: the probe release id cannot exist.
        assert.equal(approved, 0);
        assertNoSecret(ok.stdout + ok.stderr + wrong.stdout + wrong.stderr);
    } finally {
        await receiver.stop();
    }
});

test('the control secret IS accepted by the approve endpoint (one value, whole pipeline)', async () => {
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
    await new Promise((resolve) => receiver.server.listen(0, '127.0.0.1', resolve));
    const { port } = receiver.server.address();
    try {
        const body = JSON.stringify({ releaseId: '__x__', commitSha: '0'.repeat(40) });
        const { signRequest: sign } = require('../utils/deployment/auth');
        const res = await fetch(`http://127.0.0.1:${port}/deploy/approve`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...sign({ secret: CONTROL, body }).headers },
            body,
        });
        // Authenticated, then refused for the only reason that matters: the
        // release does not exist. Nothing was approved.
        assert.equal(res.status, 404);
        assert.equal((await res.json()).error, 'release_not_prepared');
    } finally {
        await receiver.stop();
    }
});


/** The wire headers, mapped onto verifyRequest's parameters. */
function verifyFromHeaders(headers, body) {
    return {
        body,
        timestamp: headers['x-primebot-timestamp'],
        nonce: headers['x-primebot-nonce'],
        signature: headers['x-primebot-signature'],
    };
}

// ── 5. One normalization function for fingerprint, HMAC and redaction ─────

test('padding never changes the fingerprint, the HMAC key or what redaction removes', () => {
    // The single most likely "the values are identical but the fingerprints
    // differ" story is an invisible newline from a paste. It cannot be the
    // cause here, and this test is the proof: every consumer derives its input
    // from `secrets.canonicalize`.
    const base = 'abcdefghijklmnop1234';
    const variants = {
        clean: base,
        leading: `   ${base}`,
        trailing: `${base}   `,
        newline: `${base}\n`,
        crlf: `${base}\r\n`,
        tab: `\t${base}\t`,
        everything: ` \r\n\t${base}\t\r\n `,
    };
    const expected = secrets.fingerprint(base);
    for (const [name, value] of Object.entries(variants)) {
        assert.equal(secrets.canonicalize(value), base, `${name}: canonical form`);
        assert.equal(secrets.fingerprint(value), expected, `${name}: same fingerprint`);

        const signed = signRequest({ secret: value, body: '{"a":1}' });
        const verified = verifyRequest({ secret: base, ...verifyFromHeaders(signed.headers, '{"a":1}') });
        assert.equal(verified.ok, true, `${name}: padded signer verifies against the clean value`);

        const cleaned = redact(`token ${base} here`, value);
        assert.equal(cleaned.includes(base), false, `${name}: redaction uses the same normalization`);
    }

    // A value that is only whitespace is not a secret at all.
    assert.equal(secrets.fingerprint('   \n\t'), null);
    assert.equal(verifyRequest({
        secret: '   ',
        timestamp: String(Date.now()),
        nonce: 'a'.repeat(32),
        signature: 'f'.repeat(64),
    }).reason, 'secret_unconfigured');
});

test('the HMAC path delegates to the shared normalizer instead of trimming on its own', () => {
    // Structural half of the previous test: if `auth.js` ever grew its own
    // `.trim()` (or stopped importing `canonicalize`) the two could drift while
    // every behavioural test above still passed.
    const fs = require('node:fs');
    const authSource = fs.readFileSync(path.join(__dirname, '..', 'utils', 'deployment', 'auth.js'), 'utf8');
    const secretsSource = fs.readFileSync(path.join(__dirname, '..', 'utils', 'deployment', 'secrets.js'), 'utf8');
    assert.match(authSource, /const \{[^}]*canonicalize[^}]*\} = require\('\.\/secrets'\)/);
    assert.equal(/\.trim\(\)/.test(authSource), false, 'auth.js must not normalize by itself');
    assert.match(authSource, /function normalizeSecret\(value\) \{\s*return canonicalize\(value\);/);
    // And the fingerprint hashes exactly that value.
    assert.match(secretsSource, /function fingerprint\(value\) \{\s*const canonical = canonicalize\(value\);/);
});

// ── 6. Approval authentication ────────────────────────────────────────────

test('approve signs with the control secret when both credentials are present', async () => {
    // The rollout used to require the deploy secret; a correctly configured
    // control secret now drives the whole pipeline, so approval must not fail
    // just because the webhook secret was never set in GitHub.
    const captured = [];
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (chunk) => { body += chunk; });
        req.on('end', () => {
            captured.push({ headers: req.headers, body });
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, approver: 'environment', status: 'APPROVED' }));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${server.address().port}`;
    try {
        const out = await cli([
            'approve', '--url', url,
            '--release-id', 'abc123def456-r7',
            '--sha', 'f'.repeat(40),
            '--deploy-run-id', '42',
        ], { DEPLOYMENT_CONTROL_SECRET: CONTROL, DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK });
        assert.equal(out.code, 0, out.stderr);
        assert.equal(captured.length, 1);

        const { headers, body } = captured[0];
        const asControl = verifyRequest({ secret: CONTROL, ...verifyFromHeaders(headers, body) });
        const asDeploy = verifyRequest({ secret: WEBHOOK, ...verifyFromHeaders(headers, body) });
        assert.equal(asControl.ok, true, 'signed with DEPLOYMENT_CONTROL_SECRET');
        assert.equal(asDeploy.ok, false, 'not signed with DEPLOYMENT_WEBHOOK_SECRET');
        assert.match(out.stdout, /signed with DEPLOYMENT_CONTROL_SECRET/);

        // It still falls back to the deploy secret when no control secret exists.
        const fallback = await cli([
            'approve', '--url', url,
            '--release-id', 'abc123def456-r8',
            '--sha', 'f'.repeat(40),
            '--deploy-run-id', '43',
        ], { DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK });
        assert.equal(fallback.code, 0, fallback.stderr);
        const second = captured[1];
        assert.equal(verifyRequest({ secret: WEBHOOK, ...verifyFromHeaders(second.headers, second.body) }).ok, true);
        assert.match(fallback.stdout, /signed with DEPLOYMENT_WEBHOOK_SECRET/);
        assertNoSecret(out.stdout + out.stderr + fallback.stdout + fallback.stderr);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('a 401 names the fingerprint this node verifies with', async () => {
    // The run log must show both sides of a mismatch; otherwise an operator has
    // to visit a node to learn what it expects.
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
    await new Promise((resolve) => receiver.server.listen(0, '127.0.0.1', resolve));
    const { port } = receiver.server.address();
    try {
        const body = JSON.stringify({ releaseId: 'x', commitSha: 'a'.repeat(40) });
        const signed = signRequest({ secret: 'a-value-the-node-does-not-hold', body });
        const res = await fetch(`http://127.0.0.1:${port}/deploy/prepare`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...signed.headers },
            body,
        });
        assert.equal(res.status, 401);
        const payload = await res.json();
        assert.equal(payload.error, 'bad_signature');
        assert.deepEqual(payload.verify, [{ variable: 'DEPLOYMENT_CONTROL_SECRET', fingerprint: secrets.fingerprint(CONTROL) }]);
        assert.match(payload.hint, /different value than this node verifies/);
    } finally {
        await receiver.stop();
    }
});
