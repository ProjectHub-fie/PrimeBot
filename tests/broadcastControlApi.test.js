/**
 * The broadcast control API is the only way GitHub Actions can start a
 * broadcast, so its authentication and its scope rules are security surface.
 * These tests drive the REAL HTTP listener with REAL HMAC signatures.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { createBroadcastControlApi, resolveBroadcastControlConfig } = require('../utils/broadcast/controlApi');
const { signRequest } = require('../utils/deployment/auth');
const { SOURCE, SCOPE, JOB_STATUS } = require('../utils/broadcast/constants');

const SECRET = 'broadcast-control-secret-1234567890';

function fakeManager(overrides = {}) {
    const calls = [];
    return {
        calls,
        nodeRole: 'sn1',
        configured: true,
        async submit(request) {
            calls.push(request);
            if (overrides.submit) return overrides.submit(request);
            return {
                ok: true,
                requestId: 'req_1',
                jobId: 'bc_1',
                totalTargets: 12,
                scope: SCOPE.GLOBAL,
                duplicate: false,
                status: JOB_STATUS.PROCESSING,
            };
        },
        async report(jobId) {
            if (overrides.report) return overrides.report(jobId);
            if (jobId !== 'bc_1') return null;
            return {
                jobId: 'bc_1',
                status: JOB_STATUS.COMPLETED,
                statusLabel: 'Completed',
                scope: SCOPE.GLOBAL,
                sourceLabel: 'GitHub Actions',
                total: 12,
                success: 12,
                failed: 0,
                skipped: 0,
                pending: 0,
                retries: 0,
                durationMs: 4200,
                durationLabel: '4.2s',
                nodes: [{ role: 'sn1', total: 12, success: 12, failed: 0, skipped: 0, open: 0, attempts: 12 }],
                failures: [],
                logs: [],
                actorTag: 'workflow',
                terminal: true,
            };
        },
        async cancel(jobId) {
            if (overrides.cancel) return overrides.cancel(jobId);
            return jobId === 'bc_1' ? { ok: true, job: { job_id: jobId } } : { ok: false, reason: 'unknown_job' };
        },
    };
}

async function withServer(manager, fn) {
    const api = createBroadcastControlApi({ manager, secret: SECRET, port: 0, bind: '127.0.0.1', log: () => {} });
    await api.listen();
    const { port } = api.server.address();
    try {
        return await fn(`http://127.0.0.1:${port}`);
    } finally {
        await api.close();
    }
}

function signedFetch(base, path, { method = 'GET', body = null, secret = SECRET, timestamp = Date.now(), tamper = null } = {}) {
    const raw = body ? JSON.stringify(body) : '';
    const signed = signRequest({ secret, body: raw, timestamp });
    const headers = {
        'content-type': 'application/json',
        'x-primebot-timestamp': signed.timestamp,
        'x-primebot-nonce': signed.nonce,
        'x-primebot-signature': tamper || signed.signature,
    };
    return fetch(`${base}${path}`, { method, headers, body: body ? raw : undefined });
}

test('an unsigned or badly signed request is refused with 401', async () => {
    const manager = fakeManager();
    await withServer(manager, async (base) => {
        const unsigned = await fetch(`${base}/broadcast/request`, { method: 'POST', body: '{}' });
        assert.equal(unsigned.status, 401);
        assert.equal((await unsigned.json()).error, 'missing_auth_headers');

        const bad = await signedFetch(base, '/broadcast/request', {
            method: 'POST',
            body: { message: 'hi' },
            secret: 'a-completely-different-secret-value',
        });
        assert.equal(bad.status, 401);
        assert.equal((await bad.json()).error, 'bad_signature');

        const stale = await signedFetch(base, '/broadcast/request', {
            method: 'POST',
            body: { message: 'hi' },
            timestamp: Date.now() - 60 * 60 * 1000,
        });
        assert.equal(stale.status, 401);
        assert.equal((await stale.json()).error, 'timestamp_out_of_window');

        assert.equal(manager.calls.length, 0, 'no rejected request ever reached the manager');
    });
});

test('a signed request creates a GLOBAL broadcast through the manager', async () => {
    const manager = fakeManager();
    await withServer(manager, async (base) => {
        const res = await signedFetch(base, '/broadcast/request', {
            method: 'POST',
            body: { message: 'Maintenance tonight', title: 'Heads up', actorTag: 'octocat', idempotencyKey: 'run-42' },
        });
        assert.equal(res.status, 202);
        const payload = await res.json();
        assert.equal(payload.ok, true);
        assert.equal(payload.jobId, 'bc_1');
        assert.equal(payload.scope, SCOPE.GLOBAL);
        assert.equal(payload.totalTargets, 12);

        assert.equal(manager.calls.length, 1);
        const call = manager.calls[0];
        assert.equal(call.source, SOURCE.GITHUB_ACTIONS, 'the API can only speak as GitHub Actions');
        assert.equal(call.authenticated, true, 'the HMAC check is what marks it authenticated');
        assert.equal(call.idempotencyKey, 'run-42');
        assert.equal(call.draft.body, 'Maintenance tonight');
        assert.equal(call.draft.title, 'Heads up');
    });
});

test('an invalid payload is rejected with 422 and the reasons', async () => {
    const manager = fakeManager({
        submit: async () => ({ ok: false, problems: ['invalid_message'], details: ['empty_message'] }),
    });
    await withServer(manager, async (base) => {
        const res = await signedFetch(base, '/broadcast/request', { method: 'POST', body: { message: '' } });
        assert.equal(res.status, 422);
        const payload = await res.json();
        assert.equal(payload.ok, false);
        assert.deepEqual(payload.problems, ['invalid_message']);
        assert.deepEqual(payload.details, ['empty_message']);
    });
});

test('status and cancel are authenticated, and report a real ledger row', async () => {
    const manager = fakeManager();
    await withServer(manager, async (base) => {
        const unauth = await fetch(`${base}/broadcast/jobs/bc_1`);
        assert.equal(unauth.status, 401);

        const status = await signedFetch(base, '/broadcast/jobs/bc_1');
        assert.equal(status.status, 200);
        const payload = await status.json();
        assert.equal(payload.report.success, 12);
        assert.match(payload.markdown, /Broadcast/);

        const missing = await signedFetch(base, '/broadcast/jobs/nope');
        assert.equal(missing.status, 404);

        const cancel = await signedFetch(base, '/broadcast/jobs/bc_1/cancel', { method: 'POST', body: {} });
        assert.equal(cancel.status, 200);
        assert.equal((await cancel.json()).ok, true);

        const cancelMissing = await signedFetch(base, '/broadcast/jobs/nope/cancel', { method: 'POST', body: {} });
        assert.equal(cancelMissing.status, 409);
    });
});

test('health is public and never leaks the secret', async () => {
    const manager = fakeManager();
    await withServer(manager, async (base) => {
        const res = await fetch(`${base}/health`);
        assert.equal(res.status, 200);
        const text = await res.text();
        assert.match(text, /"ok":true/);
        assert.ok(!text.includes(SECRET));

        const bad = await signedFetch(base, '/broadcast/request', {
            method: 'POST',
            body: { message: 'x' },
            secret: 'another-wrong-secret-value-here',
        });
        const body = await bad.text();
        assert.ok(!body.includes(SECRET), 'an auth failure never echoes the configured secret');
        assert.ok(!body.includes('another-wrong-secret-value-here'));
    });
});

test('unknown routes answer 404 and the listener needs an opt-in configuration', () => {
    const off = resolveBroadcastControlConfig({});
    assert.equal(off.enabled, false);

    const short = resolveBroadcastControlConfig({ BROADCAST_CONTROL_ENABLED: 'true', BROADCAST_CONTROL_SECRET: 'short' });
    assert.equal(short.enabled, false);
    assert.deepEqual(short.problems, ['broadcast_control_secret_missing_or_short']);

    const on = resolveBroadcastControlConfig({ BROADCAST_CONTROL_ENABLED: 'true', BROADCAST_CONTROL_SECRET: SECRET });
    assert.equal(on.enabled, true);
    assert.equal(on.problems.length, 0);

    return withServer(fakeManager(), async (base) => {
        const res = await fetch(`${base}/nope`);
        assert.equal(res.status, 404);
        assert.equal((await res.json()).error, 'not_found');
    });
});
