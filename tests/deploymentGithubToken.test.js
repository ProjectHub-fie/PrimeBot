// GitHub token resolution for release verification.
//
// The reported failure was `409 release_not_verified — github_token_unconfigured`
// on a host whose `GITHUB_TOKEN` WAS set. `DEPLOYMENT_GITHUB_TOKEN || GITHUB_TOKEN`
// short-circuits on a whitespace-only value: the panel saved a space, `trim()`
// turned it into '', and the configured fallback was never read. These tests pin
// the fallback chain, the diagnostics, and the promise that no token value can
// reach a log line.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { resolveDeploymentConfig, describeGithubVerification } = require('../utils/deployment/config');
const { verifyReleaseTag, verifyReleaseRun, verifyDeployApproval } = require('../utils/deployment/releaseVerifier');
const { createDeploymentReceiver, signedHeaders } = require('../utils/deployment/receiver');
const { DeploymentCoordinator } = require('../utils/deployment/coordinator');

const SECRET = 'k'.repeat(40);
const TOKEN = 'ghp_thisIsTheRealTokenValue0123456789';
const SHA = 'c'.repeat(40);

const CONTROL = 'c'.repeat(40);
const baseEnv = {
    DEPLOYMENT_ENABLED: 'true',
    DEPLOYMENT_WEBHOOK_SECRET: SECRET,
    DEPLOYMENT_CONTROL_SECRET: CONTROL,
    NODE_ROLE: 'sn1',
};

function configWith(env) {
    return resolveDeploymentConfig({ ...baseEnv, ...env });
}

// ── 1. Which variable is read ───────────────────────────────────────────────

test('the documented variable wins, then GITHUB_TOKEN, then GH_TOKEN', () => {
    assert.equal(configWith({ DEPLOYMENT_GITHUB_TOKEN: 'explicit' }).githubToken, 'explicit');
    assert.equal(configWith({ GITHUB_TOKEN: 'from-github-token' }).githubToken, 'from-github-token');
    assert.equal(configWith({ GH_TOKEN: 'from-gh-token' }).githubToken, 'from-gh-token');
    assert.equal(configWith({}).githubToken, null);
});

test('a blank DEPLOYMENT_GITHUB_TOKEN does not mask a configured GITHUB_TOKEN', () => {
    // The bug: a value saved as whitespace/newline is truthy, so the `||` chain
    // stopped there and the real token was never used.
    for (const blank of [' ', '   ', '\n', '\t', ' \n ']) {
        const config = configWith({ DEPLOYMENT_GITHUB_TOKEN: blank, GITHUB_TOKEN: TOKEN });
        assert.equal(config.githubToken, TOKEN, `blank ${JSON.stringify(blank)} must fall through`);
        assert.equal(config.githubTokenSource, 'GITHUB_TOKEN');
    }
});

test('surrounding whitespace is trimmed from the token, inner content is kept', () => {
    const config = configWith({ GITHUB_TOKEN: `  ${TOKEN}\n` });
    assert.equal(config.githubToken, TOKEN);
});

test('the control secret is trimmed, its source is reported, and it never falls back', () => {
    const explicit = configWith({ DEPLOYMENT_CONTROL_SECRET: `  ${CONTROL}\n` });
    assert.equal(explicit.controlSecret, CONTROL);
    assert.equal(explicit.controlSecretSource, 'DEPLOYMENT_CONTROL_SECRET');

    // No fallback: an unset control secret leaves the receiver with nothing to
    // verify registration with, so it fails fast instead of borrowing the
    // deploy secret (which would make the two capabilities indistinguishable).
    const missing = configWith({ DEPLOYMENT_CONTROL_SECRET: '' });
    assert.equal(missing.controlSecret, '');
    assert.equal(missing.secret, SECRET, 'the deploy secret is still its own value');
    assert.equal(missing.enabled, false);
    assert.ok(missing.problems.some(p => /DEPLOYMENT_CONTROL_SECRET is required/.test(p)));
    assert.equal(missing.credentialMode, 'unconfigured');
});

test('a whitespace webhook secret is trimmed too', () => {
    const config = configWith({ DEPLOYMENT_WEBHOOK_SECRET: ` ${SECRET}\n` });
    assert.equal(config.secret, SECRET);
});

test('the token source names the variable, never the value', () => {
    assert.equal(configWith({ GITHUB_TOKEN: TOKEN }).githubTokenSource, 'GITHUB_TOKEN');
    assert.equal(configWith({ DEPLOYMENT_GITHUB_TOKEN: TOKEN }).githubTokenSource, 'DEPLOYMENT_GITHUB_TOKEN');
    assert.equal(configWith({}).githubTokenSource, null);
});

test('a blank repository or workflow override falls back to the default', () => {
    const config = configWith({ DEPLOYMENT_GITHUB_REPO: '   ', DEPLOYMENT_RELEASE_WORKFLOW: ' ' });
    assert.equal(config.githubRepo, 'ProjectHub-fie/PrimeBot', 'a blank repo must not become ""');
    assert.equal(config.releaseWorkflow, 'release-deploy.yml');
});

test('a configured repository override is still honoured', () => {
    assert.equal(configWith({ DEPLOYMENT_GITHUB_REPO: 'someone/else' }).githubRepo, 'someone/else');
});

// ── 2. The diagnostic line ──────────────────────────────────────────────────

test('the startup summary reports presence and source without the token', () => {
    const configured = describeGithubVerification(configWith({ GITHUB_TOKEN: TOKEN }));
    assert.match(configured, /token configured via GITHUB_TOKEN/);
    assert.ok(!configured.includes(TOKEN), 'the summary must not contain the token');

    const missing = describeGithubVerification(configWith({}));
    assert.match(missing, /token MISSING/);
    assert.ok(!missing.includes('ghp_'));
});

// ── 3. Verification reports auth failures without leaking ────────────────────

test('a missing token reports the reason and a diagnostic, not a value', async () => {
    const events = [];
    const result = await verifyReleaseTag({
        repo: 'o/r', token: null, releaseId: 'r1', commitSha: SHA, diag: e => events.push(e),
    });
    assert.equal(result.reason, 'github_token_unconfigured');
    assert.equal(events.length, 1);
    assert.equal(events[0].tokenConfigured, false);
    assert.equal(events[0].check, 'release_tag');
});

test('a GitHub 401 is reported by status, and the token never appears in the event', async () => {
    const events = [];
    const api = async (path, token, opts) => {
        opts.diag({ check: opts.check, ok: false, status: 401, unauthorized: true });
        return { ok: false, status: 401, body: null };
    };
    const result = await verifyReleaseTag({
        repo: 'o/r', token: TOKEN, releaseId: 'r1', commitSha: SHA, api, diag: e => events.push(e),
    });
    assert.equal(result.reason, 'release_tag_unavailable:401');
    assert.equal(events[0].status, 401);
    assert.equal(events[0].unauthorized, true);
    assert.ok(!JSON.stringify(events).includes(TOKEN));
});

test('the real fetch wrapper reports success and failure statuses', async () => {
    const { githubJson } = require('../utils/deployment/releaseVerifier');
    const events = [];
    const realFetch = global.fetch;

    global.fetch = async () => ({ ok: false, status: 403, text: async () => '{}' });
    try {
        const denied = await githubJson('/repos/o/r', TOKEN, { diag: e => events.push(e), check: 'probe' });
        assert.equal(denied.status, 403);
    } finally {
        global.fetch = realFetch;
    }
    assert.equal(events[0].status, 403);
    assert.equal(events[0].ok, false);
    assert.equal(events[0].check, 'probe');
    assert.ok(!JSON.stringify(events).includes(TOKEN));
});

test('a throwing diagnostic cannot break verification', async () => {
    const api = async () => ({ ok: true, status: 200, body: { object: { sha: SHA, type: 'commit' } } });
    const result = await verifyReleaseTag({
        repo: 'o/r', token: TOKEN, releaseId: 'r1', commitSha: SHA, api,
        diag: () => { throw new Error('boom'); },
    });
    assert.equal(result.ok, true);
});

test('the deploy approval check reports token absence with its own check name', async () => {
    const events = [];
    const result = await verifyDeployApproval({
        repo: 'o/r', token: '', deployRunId: 1, commitSha: SHA, diag: e => events.push(e),
    });
    assert.equal(result.reason, 'github_token_unconfigured');
    assert.equal(events[0].check, 'deploy_approval');
});

// ── 4. The receiver logs presence, node and status — never the token ─────────

function fakeStore() {
    const nonces = new Set();
    return {
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async registerRelease(rec) {
            return { ...rec, preparedAt: new Date(), status: rec.status || 'READY' };
        },
        async getRelease() { return null; },
        async getState() { return { releaseId: null }; },
        async updateState() {},
        async getNode() { return null; },
        async audit() {},
    };
}

function captureLogger() {
    const lines = [];
    const push = level => (...args) => lines.push({ level, text: args.join(' ') });
    return { lines, log: push('log'), warn: push('warn'), error: push('error'), info: push('info') };
}

async function withReceiver({ config, verifyRelease }, fn) {
    const logger = captureLogger();
    const receiver = createDeploymentReceiver({
        config,
        coordinator: new DeploymentCoordinator({ store: fakeStore(), config, logger }),
        store: fakeStore(),
        verifyRelease,
        logger,
    });
    await receiver.start();
    try {
        return await fn(receiver, logger);
    } finally {
        await receiver.stop();
    }
}

test('the receiver announces the token source on start, never the token', async () => {
    const config = { ...configWith({ GITHUB_TOKEN: TOKEN }), port: 0, bind: '127.0.0.1' };
    await withReceiver({ config, verifyRelease: async () => ({ ok: true }) }, async (receiver, logger) => {
        const text = logger.lines.map(l => l.text).join('\n');
        assert.match(text, /token configured via GITHUB_TOKEN/);
        assert.match(text, /\[DEPLOY\] sn1:/, 'the verifying node is named');
        assert.ok(!text.includes(TOKEN), 'no token value in the startup log');
    });
});

test('a registration without a token logs the missing token and the node', async () => {
    const config = { ...configWith({}), port: 0, bind: '127.0.0.1' };
    const body = JSON.stringify({
        releaseId: 'rel-1', commitSha: SHA, workflowRunId: 7, testsPassed: true,
    });
    await withReceiver({
        config,
        verifyRelease: async ({ diag }) => {
            diag({ check: 'release_tag', ok: false, tokenConfigured: false });
            return { ok: false, reason: 'github_token_unconfigured' };
        },
    }, async (receiver, logger) => {
        const res = await fetch(`http://127.0.0.1:${receiver.server.address().port}/deploy/prepare`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...signedHeaders({ secret: CONTROL, body }) },
            body,
        });
        assert.equal(res.status, 409);
        const payload = await res.json();
        assert.equal(payload.reason, 'github_token_unconfigured');

        const text = logger.lines.map(l => l.text).join('\n');
        assert.match(text, /"stage":"github_verification","check":"release_tag","ok":false,"tokenConfigured":false/);
        assert.match(text, /\[DEPLOY\] sn1:/);
        assert.match(text, /token MISSING/);
    });
});

test('a successful GitHub check is logged with its status only', async () => {
    const config = { ...configWith({ GITHUB_TOKEN: TOKEN }), port: 0, bind: '127.0.0.1' };
    const body = JSON.stringify({ releaseId: 'rel-2', commitSha: SHA, workflowRunId: 7, testsPassed: true });
    await withReceiver({
        config,
        verifyRelease: async ({ diag }) => {
            diag({ check: 'release_tag', ok: true, status: 200 });
            diag({ check: 'release_run', ok: true, status: 200 });
            return { ok: true };
        },
    }, async (receiver, logger) => {
        await fetch(`http://127.0.0.1:${receiver.server.address().port}/deploy/prepare`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...signedHeaders({ secret: CONTROL, body }) },
            body,
        });
        const text = logger.lines.map(l => l.text).join('\n');
        assert.match(text, /"stage":"github_verification","check":"release_tag","ok":true,"status":200/);
        assert.match(text, /"stage":"github_verification","check":"release_run","ok":true,"status":200/);
        assert.ok(!text.includes(TOKEN));
    });
});

test('the full config object never carries the token into a log line', () => {
    const config = configWith({ GITHUB_TOKEN: TOKEN });
    const serialized = JSON.stringify(config);
    assert.ok(serialized.includes(TOKEN), 'the config does hold the token in memory');
    assert.ok(!describeGithubVerification(config).includes(TOKEN));
    assert.ok(!describeGithubVerification(config).includes(TOKEN.slice(0, 8)));
});
