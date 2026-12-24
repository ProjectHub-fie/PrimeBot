// Deployment-control authentication diagnostics.
//
// The production failure this pins: `deploy-control prepare` answered
// `401 bad_signature` with "GitHub secret fingerprint 8a80e3d8" while SN1
// reported 707e482a, and nothing said *why* the two differed. The receiver had
// no DEPLOYMENT_CONTROL_SECRET, so it verified with DEPLOYMENT_WEBHOOK_SECRET
// (a fallback the client never named), while the RELEASE job signed with the
// repository control secret.
//
// These tests drive the real `scripts/deploy-control.js` and the real HMAC
// implementation against a receiver-shaped stub, and assert:
//   - one canonical form and one fingerprint algorithm on both sides;
//   - a matching secret authenticates;
//   - a differing secret fails with a named cause (both sources + fingerprints)
//     BEFORE an unusable signed request is sent;
//   - a missing secret is a configuration error, never a 401 narrative;
//   - whitespace/newlines and the control→webhook fallback behave predictably;
//   - no secret value ever reaches stdout/stderr.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const run = promisify(execFile);
const { verifyRequest, signRequest } = require('../utils/deployment/auth');
const secrets = require('../utils/deployment/secrets');
const { resolveDeploymentConfig } = require('../utils/deployment/config');

const CONTROL = path.join(__dirname, '..', 'scripts', 'deploy-control.js');
const REPO_SECRET = 'r'.repeat(40);        // what RELEASE signs with (repo scope)
const NODE_SECRET = 'n'.repeat(40);        // what the node verifies with
const WEBHOOK_SECRET = 'w'.repeat(40);     // the deploy secret / fallback
const RELEASE = 'abcdef123456-r7';
const SHA = 'a'.repeat(40);
const PREPARE = ['prepare', '--release-id', RELEASE, '--sha', SHA, '--run-id', '4242'];

/** An independent implementation of the published scheme, used to prove parity. */
function independentFingerprint(value) {
    return crypto.createHash('sha256').update(String(value).trim(), 'utf8').digest('hex').slice(0, 8);
}

/**
 * A receiver-shaped stub: `/deploy/identity` publishes what the real receiver
 * publishes, and `/deploy/prepare` verifies the signature with the REAL
 * `verifyRequest`. Requests are recorded so a test can prove that a preflight
 * mismatch never sent a signed call.
 */
async function stub({ identitySecret = NODE_SECRET, mode = 'dual_secret', legacyIdentity = false, prepareStatus = 'READY' } = {}) {
    const seen = [];
    const server = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const body = Buffer.concat(chunks).toString('utf8');
            seen.push({ method: req.method, url: req.url });

            if (req.method === 'GET' && req.url === '/deploy/identity') {
                const payload = {
                    ok: true,
                    nodeId: 'sn1',
                    role: 'sn1',
                    controlSecretSource: mode === 'legacy_fallback'
                        ? 'DEPLOYMENT_WEBHOOK_SECRET' : 'DEPLOYMENT_CONTROL_SECRET',
                    controlSecretPresent: mode !== 'legacy_fallback',
                    webhookSecretPresent: true,
                    controlSecretFingerprint: identitySecret ? secrets.fingerprint(identitySecret) : null,
                    webhookSecretFingerprint: secrets.fingerprint(WEBHOOK_SECRET),
                };
                // A build from before this change answers without the scheme
                // marker, which the client must treat as "no verdict".
                if (!legacyIdentity) {
                    payload.credentialMode = mode;
                    payload.fingerprintAlgorithm = 'sha256:8';
                }
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify(payload));
                return;
            }

            if (req.method === 'POST' && req.url === '/deploy/prepare') {
                const auth = verifyRequest({
                    secret: identitySecret,
                    body,
                    timestamp: req.headers['x-primebot-timestamp'],
                    nonce: req.headers['x-primebot-nonce'],
                    signature: req.headers['x-primebot-signature'],
                });
                if (!auth.ok) {
                    res.writeHead(401, { 'content-type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: auth.reason }));
                    return;
                }
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ ok: true, releaseId: RELEASE, commitSha: SHA, status: prepareStatus }));
                return;
            }

            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'not_found' }));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}`,
        seen,
        prepareCalls: () => seen.filter((r) => r.url === '/deploy/prepare').length,
        close: () => new Promise((resolve) => server.close(resolve)),
    };
}

function cli(args, env = {}) {
    return run(process.execPath, [CONTROL, ...args], {
        env: { PATH: process.env.PATH, ...env },
    }).then(
        (out) => ({ code: 0, stdout: out.stdout, stderr: out.stderr }),
        (err) => ({ code: err.code, stdout: err.stdout || '', stderr: err.stderr || '' }),
    );
}

function assertNoSecretLeak(out, ...values) {
    for (const value of values) {
        assert.equal(out.stdout.includes(value), false, 'stdout must never contain a secret');
        assert.equal(out.stderr.includes(value), false, 'stderr must never contain a secret');
    }
}

// ── Canonical form + fingerprint parity ────────────────────────────────────

test('one canonical form: trailing whitespace and CRLF cannot change the key', () => {
    assert.equal(secrets.canonicalize(`  ${REPO_SECRET}\r\n`), REPO_SECRET);
    assert.equal(secrets.fingerprint(`  ${REPO_SECRET}\n`), secrets.fingerprint(REPO_SECRET));
    assert.equal(secrets.fingerprint(`${REPO_SECRET}   `), secrets.fingerprint(REPO_SECRET));
});

test('GitHub and the receiver calculate the fingerprint with the same algorithm', () => {
    // The auth module (used by the signer AND the verifier) and the secrets
    // module (used by the diagnostics) must agree, and both must equal an
    // independent SHA-256/8 computation of the canonical value.
    const { secretFingerprint } = require('../utils/deployment/auth');
    const expected = independentFingerprint(NODE_SECRET);
    assert.equal(secrets.fingerprint(NODE_SECRET), expected);
    assert.equal(secretFingerprint(NODE_SECRET), expected);
    assert.match(expected, /^[0-9a-f]{8}$/);
    assert.equal(expected.length, 8, 'never a full hash');
    assert.equal(expected.includes(NODE_SECRET), false);
});

test('inspection names a paste accident without exposing the value', () => {
    const trailing = secrets.inspect(`${NODE_SECRET}\n`);
    assert.deepEqual(trailing.issues, ['trimmed_whitespace']);

    const internal = secrets.inspect(`${'a'.repeat(20)}\n${'b'.repeat(20)}`);
    assert.ok(internal.issues.includes('internal_whitespace'), 'an embedded newline is named');

    // An empty string and an absent variable are indistinguishable in Actions.
    assert.deepEqual(secrets.inspect('').issues, ['missing']);
    assert.deepEqual(secrets.inspect('   ').issues, ['blank']);
    assert.deepEqual(secrets.inspect(undefined).issues, ['missing']);
    assert.deepEqual(secrets.inspect('short').issues, ['too_short']);
    assert.equal(JSON.stringify(secrets.inspect(`${NODE_SECRET}\n`)).includes(NODE_SECRET), false);
});

// ── Precedence + fallback ──────────────────────────────────────────────────

test('secret precedence: explicit control secret wins over the webhook fallback', () => {
    const dual = secrets.resolveSecret(
        { DEPLOYMENT_CONTROL_SECRET: CONTROL, DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET },
        'DEPLOYMENT_CONTROL_SECRET',
        { fallbackVar: 'DEPLOYMENT_WEBHOOK_SECRET' },
    );
    assert.equal(dual.source, 'DEPLOYMENT_CONTROL_SECRET');
    assert.equal(dual.fallback, false);
    assert.equal(dual.present, true);
    assert.equal(dual.fingerprint, secrets.fingerprint(CONTROL));
});

test('the control secret has no fallback — blank or absent is a configuration error', () => {
    // The deploy secret is present and usable, and is still NOT used: one
    // variable per capability, or a 401 becomes unexplainable.
    const blank = secrets.resolveControlSecret(
        { DEPLOYMENT_CONTROL_SECRET: '   ', DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET },
    );
    assert.equal(blank.present, false);
    assert.equal(blank.fallback, false, 'never a fallback');
    assert.equal(blank.source, 'DEPLOYMENT_CONTROL_SECRET', 'the source never changes variable');
    assert.equal(blank.fingerprint, null);
    assert.ok(blank.issues.includes('blank'), 'the blank variable is reported as blank');
    assert.equal(blank.usable, false);

    const absent = secrets.resolveControlSecret({ DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET });
    assert.equal(absent.usable, false);
    assert.ok(absent.issues.includes('missing'));
    assert.equal(absent.fingerprint, null);
    assert.equal(secrets.credentialMode(absent, secrets.resolveSecret(
        { DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET }, 'DEPLOYMENT_WEBHOOK_SECRET')), 'unconfigured');
});

test('the receiver fails fast without a control secret and never borrows the deploy secret', () => {
    const webhookOnly = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET,
    });
    assert.equal(webhookOnly.enabled, false, 'no control secret means no receiver');
    assert.equal(webhookOnly.controlSecret, '', 'never the webhook secret');
    assert.equal(webhookOnly.credentialMode, 'unconfigured');
    assert.ok(webhookOnly.problems.some((p) => /DEPLOYMENT_CONTROL_SECRET is required/.test(p)));

    const blankConfig = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
        DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET, DEPLOYMENT_CONTROL_SECRET: '   ',
    });
    assert.equal(blankConfig.enabled, false, 'a blank control secret is a configuration error');
    assert.ok(blankConfig.problems.some((p) => /DEPLOYMENT_CONTROL_SECRET is required/.test(p)));

    const dualConfig = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
        DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET, DEPLOYMENT_CONTROL_SECRET: CONTROL,
    });
    assert.equal(dualConfig.enabled, true);
    assert.equal(dualConfig.credentialMode, 'dual_secret');
    assert.equal(dualConfig.controlSecretPresent, true);
    assert.deepEqual(dualConfig.warnings, []);

    // The same value on both sides works, but is reported as the weaker layout.
    const shared = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
        DEPLOYMENT_WEBHOOK_SECRET: CONTROL, DEPLOYMENT_CONTROL_SECRET: CONTROL,
    });
    assert.equal(shared.enabled, true);
    assert.equal(shared.credentialMode, 'shared_secret');
    assert.equal(shared.warnings.length, 1);
    assert.match(shared.warnings[0], /same value/);
});

// ── End-to-end: matching secret authenticates ─────────────────────────────

test('a matching secret authenticates the registration', async () => {
    const receiver = await stub({ identitySecret: NODE_SECRET });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], {
            DEPLOYMENT_CONTROL_SECRET: NODE_SECRET,
        });
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, new RegExp(`registered ${RELEASE}`));
        assert.equal(receiver.prepareCalls(), 1, 'the signed call was sent');
        assertNoSecretLeak(out, NODE_SECRET);
    } finally {
        await receiver.close();
    }
});

test('a trailing newline in the job secret still matches the node', async () => {
    const receiver = await stub({ identitySecret: NODE_SECRET });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], {
            DEPLOYMENT_CONTROL_SECRET: `${NODE_SECRET}\r\n`,
        });
        assert.equal(out.code, 0, out.stderr);
        assert.equal(receiver.prepareCalls(), 1);
    } finally {
        await receiver.close();
    }
});

// ── End-to-end: different secret → named failure, no wasted request ────────

test('a different secret fails with both sources and fingerprints, before signing', async () => {
    const receiver = await stub({ identitySecret: NODE_SECRET, mode: 'dual_secret' });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], {
            DEPLOYMENT_CONTROL_SECRET: REPO_SECRET,
        });
        assert.notEqual(out.code, 0);
        assert.equal(receiver.prepareCalls(), 0, 'no request that was certain to 401 was sent');

        assert.match(out.stderr, /secret mismatch/);
        assert.match(out.stderr, /GitHub \(this job\): DEPLOYMENT_CONTROL_SECRET fingerprint [0-9a-f]{8}/);
        assert.match(out.stderr, new RegExp(`fingerprint ${secrets.fingerprint(NODE_SECRET)}`));
        assert.match(out.stderr, /REPOSITORY level/, 'names the repository-vs-environment scope');
        assertNoSecretLeak(out, REPO_SECRET, NODE_SECRET, WEBHOOK_SECRET);
    } finally {
        await receiver.close();
    }
});

test('a node still running the old fallback build is flagged as such', async () => {
    // An un-upgraded SN1 verifies registration with the webhook secret, so the
    // fingerprint it publishes is that secret's and never changes — the exact
    // 8a80e3d8-vs-707e482a confusion. The client must name the stale build
    // rather than let it look like a wrong control secret.
    const receiver = await stub({ identitySecret: WEBHOOK_SECRET, mode: 'legacy_fallback' });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], {
            DEPLOYMENT_CONTROL_SECRET: REPO_SECRET,
        });
        assert.notEqual(out.code, 0);
        assert.equal(receiver.prepareCalls(), 0);
        assert.match(out.stderr, /DEPLOYMENT_WEBHOOK_SECRET — this node still runs a build that falls back/);
        assert.match(out.stderr, new RegExp(secrets.fingerprint(WEBHOOK_SECRET)));
        assertNoSecretLeak(out, REPO_SECRET, WEBHOOK_SECRET);
    } finally {
        await receiver.close();
    }
});

// ── Missing secret → explicit configuration error ─────────────────────────

test('a missing secret is a configuration error, not a 401', async () => {
    const receiver = await stub({ identitySecret: NODE_SECRET });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], {
            DEPLOYMENT_CONTROL_SECRET: '',
        });
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /DEPLOYMENT_CONTROL_SECRET is missing or shorter than 16 characters/);
        assert.match(out.stderr, /there is no fallback: DEPLOYMENT_WEBHOOK_SECRET signs approval\/rollout, never registration/);
        assert.equal(out.stderr.includes('bad_signature'), false, 'not misreported as a signature failure');
        assert.equal(receiver.prepareCalls(), 0);
    } finally {
        await receiver.close();
    }
});

test('a short secret is rejected before any request', async () => {
    const receiver = await stub({ identitySecret: NODE_SECRET });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], {
            DEPLOYMENT_CONTROL_SECRET: 'too-short',
        });
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /shorter than 16 characters/);
        assert.equal(receiver.seen.length, 0, 'not even the identity probe ran');
    } finally {
        await receiver.close();
    }
});

// ── Fallback behaviour when a host cannot answer the probe ────────────────

test('a node that omits the fingerprint scheme is still compared, not skipped', async () => {
    // Half-upgraded fleet: a pre-#193 receiver publishes the fingerprint but not
    // the algorithm field. It must still be READ (skipping it made the preflight
    // blind on exactly the hosts being upgraded) while never BLOCKING a
    // matching value — and a mismatch is caught before a doomed signed request.
    const receiver = await stub({ identitySecret: NODE_SECRET, legacyIdentity: true });
    try {
        const ok = await cli([...PREPARE, '--url', receiver.url], { DEPLOYMENT_CONTROL_SECRET: NODE_SECRET });
        assert.equal(ok.code, 0, ok.stderr);
        assert.equal(receiver.prepareCalls(), 1, 'a matching legacy node still registers');

        const wrong = await cli([...PREPARE, '--url', receiver.url], { DEPLOYMENT_CONTROL_SECRET: REPO_SECRET });
        assert.notEqual(wrong.code, 0);
        assert.equal(receiver.prepareCalls(), 1, 'no request certain to 401 was sent');
        assert.match(wrong.stderr, /secret mismatch/);
        assert.match(wrong.stderr, /GitHub \(this job\): DEPLOYMENT_CONTROL_SECRET fingerprint [0-9a-f]{8}/);
        assert.match(wrong.stderr, new RegExp(`fingerprint ${secrets.fingerprint(NODE_SECRET)}`));
        assertNoSecretLeak(wrong, REPO_SECRET, NODE_SECRET);
    } finally {
        await receiver.close();
    }
});

test('--skip-preflight keeps the previous behaviour available', async () => {
    const receiver = await stub({ identitySecret: NODE_SECRET });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url, '--skip-preflight'], {
            DEPLOYMENT_CONTROL_SECRET: REPO_SECRET,
        });
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /bad_signature/);
        assert.equal(receiver.prepareCalls(), 1);
    } finally {
        await receiver.close();
    }
});

// ── The workflow's fingerprint trail ──────────────────────────────────────

test('fingerprint names the source and an 8-char fingerprint, never a value', async () => {
    const dual = await cli(['fingerprint'], {
        DEPLOYMENT_CONTROL_SECRET: REPO_SECRET, DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET,
    });
    assert.equal(dual.code, 0, dual.stderr);
    assert.match(dual.stdout, new RegExp(`control: DEPLOYMENT_CONTROL_SECRET fingerprint ${secrets.fingerprint(REPO_SECRET)}`));
    assert.match(dual.stdout, new RegExp(`webhook: DEPLOYMENT_WEBHOOK_SECRET fingerprint ${secrets.fingerprint(WEBHOOK_SECRET)}`));
    assert.match(dual.stdout, /mode: dual_secret/);
    assertNoSecretLeak(dual, REPO_SECRET, WEBHOOK_SECRET);

    // A webhook secret alone is NOT a control secret: the reading says nothing is
    // configured and the mode says so, instead of silently reporting the
    // webhook fingerprint as the control one.
    const missing = await cli(['fingerprint'], { DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET });
    assert.match(missing.stdout, /control: DEPLOYMENT_CONTROL_SECRET is not set/);
    assert.match(missing.stdout, /mode: unconfigured/);
    assert.match(missing.stderr, /REPOSITORY secret/, 'warns about the repository-vs-environment scope');
});

test('fingerprint --expect-control fails when the job cannot see the control secret', async () => {
    const missing = await cli(['fingerprint', '--expect-control'], {});
    assert.notEqual(missing.code, 0);
    assert.match(missing.stderr, /DEPLOYMENT_CONTROL_SECRET is not set in this job, and it must be a repository secret/);
    assert.match(missing.stderr, /gh secret set DEPLOYMENT_CONTROL_SECRET/);

    const fallbackOnly = await cli(['fingerprint', '--expect-control'], {
        DEPLOYMENT_WEBHOOK_SECRET: WEBHOOK_SECRET,
    });
    assert.notEqual(fallbackOnly.code, 0, 'a webhook fallback must not satisfy the release job');

    const ok = await cli(['fingerprint', '--expect-control'], {
        DEPLOYMENT_CONTROL_SECRET: REPO_SECRET,
    });
    assert.equal(ok.code, 0, ok.stderr);
    assertNoSecretLeak(ok, REPO_SECRET);
});

// ── The signing path still uses the canonical secret ──────────────────────

test('signRequest and verifyRequest agree on a whitespace-padded secret', () => {
    const signed = signRequest({ secret: ` ${NODE_SECRET}\n`, body: '{}' });
    const verified = verifyRequest({
        secret: NODE_SECRET,
        body: '{}',
        timestamp: signed.timestamp,
        nonce: signed.nonce,
        signature: signed.signature,
    });
    assert.equal(verified.ok, true);
});
