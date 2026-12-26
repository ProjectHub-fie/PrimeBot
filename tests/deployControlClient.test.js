// Failure modes of the deployment-control client used by the RELEASE and
// DEPLOYMENT sections.
//
// These drive the real scripts/deploy-control.js against a stub receiver, so
// the exact exit code and the message an operator sees are pinned. A missing or
// malformed control URL must fail loudly (a release that is not registered
// cannot be approved), and a rejected registration must never look like a
// success.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const run = promisify(execFile);
const { verifyRequest } = require('../utils/deployment/auth');
const { post } = require('../scripts/deploy-control');
const CONTROL = path.join(__dirname, '..', 'scripts', 'deploy-control.js');
const SECRET = 's'.repeat(40);
const RELEASE = 'abcdef123456-r7';
const SHA = 'a'.repeat(40);

async function stub(handler) {
    const server = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const body = Buffer.concat(chunks).toString('utf8');
            const { status, payload } = handler({ method: req.method, url: req.url, body, headers: req.headers });
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(payload));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((resolve) => server.close(resolve)),
    };
}

function cli(args, env = {}) {
    return run(process.execPath, [CONTROL, ...args], {
        env: { PATH: process.env.PATH, DEPLOYMENT_CONTROL_SECRET: SECRET, ...env },
    }).then(
        (out) => ({ code: 0, stdout: out.stdout, stderr: out.stderr }),
        (err) => ({ code: err.code, stdout: err.stdout || '', stderr: err.stderr || '' }),
    );
}

const PREPARE = ['prepare', '--release-id', RELEASE, '--sha', SHA, '--run-id', '4242'];

test('a missing control URL fails registration instead of silently skipping it', async () => {
    const out = await cli(PREPARE);
    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /DEPLOY_CONTROL_URL is missing/);
});

test('an invalid control URL is rejected before any request is sent', async () => {
    const out = await cli([...PREPARE, '--url', 'sn1.example.com:8790']);
    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /--url must start with http:\/\/ or https:\/\//);
});

test('an authentication failure is reported as a rejection, not a success', async () => {
    const receiver = await stub(() => ({ status: 401, payload: { ok: false, error: 'bad_signature' } }));
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /registration rejected \(401\): bad_signature/);
    } finally {
        await receiver.close();
    }
});

test('probe uses the unauthenticated identity endpoint, not an unsigned prepare', async () => {
    const seen = [];
    const receiver = await stub((req) => {
        seen.push(`${req.method} ${req.url}`);
        if (req.url === '/deploy/identity') {
            return {
                status: 200,
                payload: {
                    ok: true, nodeId: 'sn1', role: 'sn1',
                    controlSecretSource: 'DEPLOYMENT_CONTROL_SECRET',
                    controlSecretFingerprint: 'aaaaaaaa',
                    webhookSecretFingerprint: 'bbbbbbbb',
                    commitSha: 'a5c3fea242e2047527280d8f37faf57251034283',
                    approvalPolicy: 'deploy_run_verification',
                },
            };
        }
        return { status: 401, payload: { ok: false, error: 'missing_auth_headers' } };
    });
    try {
        const out = await cli(['probe', '--url', receiver.url]);
        assert.equal(out.code, 0, out.stderr);
        // The running build and its approval policy are part of the probe: a fleet on
        // an older commit than the workflow must be visible before an approval.
        assert.match(out.stdout, /control API present \(node=sn1 role=sn1 build=a5c3fea242e2 policy=deploy_run_verification control=DEPLOYMENT_CONTROL_SECRET\)/);
        assert.equal(seen.some((line) => line.includes('/deploy/prepare')), false);
    } finally {
        await receiver.close();
    }
});

test('a bad signature names the matching variables and a fingerprint, never the secret', async () => {
    const receiver = await stub(() => ({ status: 401, payload: { ok: false, error: 'bad_signature' } }));
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /DEPLOYMENT_CONTROL_SECRET/);
        assert.match(out.stderr, /DEPLOYMENT_WEBHOOK_SECRET/);
        assert.match(out.stderr, /fingerprint [0-9a-f]{8}/);
        assert.equal(out.stderr.includes(SECRET), false);
    } finally {
        await receiver.close();
    }
});

test('a trailing newline in the control secret is ignored on the client side', async () => {
    const receiver = await stub((req) => {
        const ok = verifyRequest({
            secret: SECRET,
            body: req.body,
            timestamp: req.headers['x-primebot-timestamp'],
            nonce: req.headers['x-primebot-nonce'],
            signature: req.headers['x-primebot-signature'],
        }).ok;
        return ok
            ? { status: 200, payload: { ok: true, status: 'READY' } }
            : { status: 401, payload: { ok: false, error: 'bad_signature' } };
    });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url], { DEPLOYMENT_CONTROL_SECRET: `${SECRET}\n` });
        assert.equal(out.code, 0, out.stderr);
    } finally {
        await receiver.close();
    }
});

test('identity prints the node source and fingerprints without the secret', async () => {
    const receiver = await stub(() => ({
        status: 200,
        payload: {
            ok: true, nodeId: 'sn1', role: 'sn1',
            controlSecretSource: 'DEPLOYMENT_WEBHOOK_SECRET',
            controlSecretFingerprint: 'aaaaaaaa',
            webhookSecretFingerprint: 'aaaaaaaa',
        },
    }));
    try {
        const out = await cli(['identity', '--url', receiver.url]);
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, /node=sn1/);
        assert.match(out.stdout, /control=DEPLOYMENT_WEBHOOK_SECRET/);
        assert.match(out.stdout, /controlFingerprint=aaaaaaaa/);
        assert.match(out.stdout, /local DEPLOYMENT_CONTROL_SECRET fingerprint/);
        assert.equal(out.stdout.includes(SECRET), false);
        assert.equal(out.stderr.includes(SECRET), false);
    } finally {
        await receiver.close();
    }
});

test('check-secret proves a matching secret without registering anything', async () => {
    let seen = null;
    const receiver = await stub((req) => {
        seen = req;
        return { status: 404, payload: { ok: false, error: 'release_not_prepared' } };
    });
    try {
        const out = await cli(['check-secret', '--url', receiver.url]);
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, /DEPLOYMENT_CONTROL_SECRET matches/);
        assert.equal(seen.method, 'GET');
        // A release id that can never exist: real ids are `<sha12>-r<run>`.
        assert.match(seen.url, /\/deploy\/release\?releaseId=__secret_check_nonexistent__/);
    } finally {
        await receiver.close();
    }
});

test('check-secret reports a mismatch and never prints the secret', async () => {
    const receiver = await stub(() => ({ status: 401, payload: { ok: false, error: 'bad_signature' } }));
    try {
        const out = await cli(['check-secret', '--url', receiver.url]);
        assert.notEqual(out.code, 0);
        assert.match(out.stdout, /DEPLOYMENT_CONTROL_SECRET does NOT match/);
        assert.equal(out.stdout.includes(SECRET), false);
        assert.equal(out.stderr.includes(SECRET), false);
    } finally {
        await receiver.close();
    }
});

test('an HTTP 404 names the host running a build without the control API', async () => {
    const receiver = await stub(() => ({ status: 404, payload: { ok: false, error: 'not_found' } }));
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /not_found/);
        assert.match(out.stderr, /running a build older than this workflow/);
    } finally {
        await receiver.close();
    }
});

test('an HTTP 409 explains why the release was refused', async () => {
    const receiver = await stub(() => ({
        status: 409,
        payload: { ok: false, error: 'release_not_verified', reason: 'workflow_run_not_successful:failure' },
    }));
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /registration rejected \(409\): release_not_verified/);
        assert.match(out.stderr, /workflow_run_not_successful:failure/);
    } finally {
        await receiver.close();
    }
});

test('a successful registration exits zero and reports the stored status', async () => {
    let seen = null;
    const receiver = await stub((req) => {
        seen = req;
        return { status: 200, payload: { ok: true, releaseId: RELEASE, status: 'READY', commitSha: SHA } };
    });
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, /registered .* as READY/);
        assert.equal(seen.method, 'POST');
        assert.equal(seen.url, '/deploy/prepare');
        assert.match(seen.headers['x-primebot-signature'] || '', /^[0-9a-f]{64}$/);
        assert.equal(typeof seen.headers['x-primebot-nonce'], 'string');
        assert.match(seen.headers['x-primebot-timestamp'] || '', /^\d+$/);
    } finally {
        await receiver.close();
    }
});

test('a 200 that is not READY still fails the release', async () => {
    const receiver = await stub(() => ({ status: 200, payload: { ok: true, releaseId: RELEASE, status: 'FAILED' } }));
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /is FAILED, not READY/);
    } finally {
        await receiver.close();
    }
});

test('the control secret is never printed, even on a rejection', async () => {
    const receiver = await stub(() => ({ status: 401, payload: { ok: false, error: 'bad_signature' } }));
    try {
        const out = await cli([...PREPARE, '--url', receiver.url]);
        assert.equal(out.stderr.includes(SECRET), false);
        assert.equal(out.stdout.includes(SECRET), false);
    } finally {
        await receiver.close();
    }
});

test('the read-only status call requires a URL too', async () => {
    const out = await cli(['status', '--release-id', RELEASE, '--sha', SHA]);
    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /--url \(or DEPLOY_CONTROL_URL\) is required/);
});

// ── three hosts, one registry ──────────────────────────────────────────────

test('a comma-separated host list registers on the first host that answers', async () => {
    const receiver = await stub(() => ({ status: 200, payload: { ok: true, status: 'READY' } }));
    try {
        const out = await cli([...PREPARE, '--url', `http://127.0.0.1:1,${receiver.url}`]);
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, new RegExp(`via ${receiver.url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
    } finally {
        await receiver.close();
    }
});

test('an unreachable host falls through to the next one', async () => {
    const receiver = await stub(() => ({ status: 200, payload: { ok: true, status: 'READY' } }));
    try {
        const out = await cli([...PREPARE, '--url', 'http://127.0.0.1:1', '--url', receiver.url]);
        assert.equal(out.code, 0, out.stderr);
    } finally {
        await receiver.close();
    }
});

test('a stale host (404 not_found) falls through to the next one', async () => {
    const stale = await stub(() => ({ status: 404, payload: { ok: false, error: 'not_found' } }));
    const fresh = await stub(() => ({ status: 200, payload: { ok: true, status: 'READY' } }));
    try {
        const out = await cli([...PREPARE, '--url', `${stale.url},${fresh.url}`]);
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, /as READY/);
    } finally {
        await stale.close();
        await fresh.close();
    }
});

test('every host being unreachable is a hard failure, never a silent skip', async () => {
    const out = await cli([...PREPARE, '--url', 'http://127.0.0.1:1,http://127.0.0.1:2']);
    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /no control host accepted the registration/);
    assert.match(out.stderr, /127\.0\.0\.1:1/);
    assert.match(out.stderr, /127\.0\.0\.1:2/);
    assert.match(out.stdout, /"stage":"release_registration"/);
    assert.match(out.stdout, /"code":"ECONNREFUSED"/);
    assert.match(out.stdout, /"retryCount":2/);
    assert.match(out.stderr, /attempts=3/);
});

test('registration client retries and reports network timeouts without exposing credentials', async () => {
    const originalFetch = global.fetch;
    const originalLog = console.log;
    const lines = [];
    let calls = 0;
    global.fetch = async () => {
        calls += 1;
        const error = new Error('request timed out');
        error.name = 'TimeoutError';
        error.cause = Object.assign(new Error(`connect timeout for ${SECRET}`), { code: 'UND_ERR_CONNECT_TIMEOUT' });
        throw error;
    };
    console.log = (line) => lines.push(String(line));
    try {
        const result = await post('https://receiver.example/deploy/prepare', {}, SECRET, {
            soft: true, retries: 1, stage: 'release_registration',
        });
        assert.equal(result.timedOut, true);
        assert.equal(result.timeoutMs, 20_000);
        assert.equal(result.retryCount, 1);
        assert.equal(calls, 2);
        const output = lines.join('\n');
        assert.match(output, /UND_ERR_CONNECT_TIMEOUT/);
        assert.match(output, /"final":true/);
        assert.equal(output.includes(SECRET), false);
    } finally {
        global.fetch = originalFetch;
        console.log = originalLog;
    }
});

test('a real rejection from one host is not retried on another', async () => {
    const rejecting = await stub(() => ({
        status: 409,
        payload: { ok: false, error: 'release_not_verified', reason: 'workflow_run_not_successful:failure' },
    }));
    const fresh = await stub(() => ({ status: 200, payload: { ok: true, status: 'READY' } }));
    try {
        const out = await cli([...PREPARE, '--url', `${rejecting.url},${fresh.url}`]);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /registration rejected \(409\)/);
    } finally {
        await rejecting.close();
        await fresh.close();
    }
});
