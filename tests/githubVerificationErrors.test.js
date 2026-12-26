// GitHub verification failures must be reported as failures.
//
// `resolveVerificationRun` used to drop non-OK GitHub responses with `continue`
// and then report `no_verification_run_for_sha`. A 401 (bad/expired token) or a
// 403 (missing `actions: read`) therefore looked exactly like "this commit has
// no CI run", sending the operator off to create a run that may already exist —
// while the real fault was the credential.
//
// The rules pinned here:
//
//   * a read that fails is NOT evidence of absence: 401/403 (and any status
//     when nothing answered at all) → `github_verification_unavailable:<status>`
//     with the hint from `githubStatusHint()`;
//   * `no_verification_run_for_sha` only when GitHub DID return run data and it
//     contains no run for this commit;
//   * 401/403 dominates partial data: being blind for one workflow means we may
//     not claim the run does not exist;
//   * 404 for a single workflow is tolerated when another answered, because the
//     default allowlist names CI files a repository may not have.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const {
    resolveVerificationRun, githubStatusHint, DEFAULT_VERIFICATION_WORKFLOWS,
} = require('../utils/deployment/releaseVerifier');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { resolveDeploymentConfig } = require('../utils/deployment/config');
const { signRequest } = require('../utils/deployment/auth');

const SHA = 'a'.repeat(40);
const OTHER_SHA = 'b'.repeat(40);
const REPO = 'ProjectHub-fie/PrimeBot';

/**
 * GitHub scopes a runs list to the workflow in the path, so every run it returns
 * belongs to that workflow. The stubs model that: each run's `path` is stamped
 * with the workflow whose endpoint answered, which is what the resolver now
 * checks as well (defence in depth against a renamed/proxied response).
 */
function stampRuns(body, file) {
    if (!body || !Array.isArray(body.workflow_runs)) return body;
    return {
        ...body,
        workflow_runs: body.workflow_runs.map((r) => ({ ...r, path: `.github/workflows/${file}` })),
    };
}

const respondent = (status, body = null) => async (p) => {
    const file = decodeURIComponent((String(p).match(/workflows\/([^/]+)\/runs/) || [])[1] || 'primebot-tests.yml');
    return { ok: status >= 200 && status < 300, status, body: stampRuns(body, file) };
};
const throwing = (message = 'ECONNRESET') => async () => { throw new Error(message); };

/** Answer per workflow file: `{ 'a.yml': { status, runs }, 'b.yml': … }`. */
function perWorkflow(map) {
    return async (p) => {
        const file = decodeURIComponent((p.match(/workflows\/([^/]+)\/runs/) || [])[1]);
        const spec = map[file] || { status: 404 };
        if (spec.throw) throw new Error(spec.throw);
        return {
            ok: spec.status >= 200 && spec.status < 300,
            status: spec.status,
            body: spec.runs ? stampRuns({ workflow_runs: spec.runs }, file) : null,
        };
    };
}

function run(overrides = {}) {
    return {
        id: 1001,
        head_sha: SHA,
        status: 'completed',
        conclusion: 'success',
        path: '.github/workflows/primebot-tests.yml',
        repository: { full_name: REPO },
        html_url: 'https://github.com/o/r/actions/runs/1001',
        created_at: '2026-12-24T10:00:00Z',
        run_started_at: '2026-12-24T10:00:00Z',
        ...overrides,
    };
}

const resolve = (api, extra = {}) => resolveVerificationRun({
    repo: REPO, token: 'token', commitSha: SHA, workflowFiles: ['primebot-tests.yml'], api, waitMs: 0, ...extra,
});

// ── The hint source ──────────────────────────────────────────────────────

test('githubStatusHint explains 401, 403 and 404, and stays null otherwise', () => {
    assert.match(githubStatusHint(401), /401.*invalid, expired or revoked/);
    assert.match(githubStatusHint(403), /403.*(permission|contents:read \+ actions:read)/);
    assert.match(githubStatusHint(404), /404.*(cannot see|does not exist)/);
    assert.equal(githubStatusHint(500), null);
    assert.equal(githubStatusHint(429), null);
    assert.equal(githubStatusHint(0), null);
    // Accepts strings too: statuses arrive from HTTP layers as either.
    assert.match(githubStatusHint('401'), /401/);
});

// ── 401 / 403: authentication and permission ─────────────────────────────

test('HTTP 401 on every workflow is reported as an auth failure, not a missing run', async () => {
    const res = await resolve(respondent(401));
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'github_verification_unavailable:401');
    assert.equal(res.status, 401);
    assert.match(res.hint, /401/);
    assert.match(res.hint, /invalid, expired or revoked/);
    assert.match(res.detail, /401/);
    assert.notEqual(res.reason, 'no_verification_run_for_sha');
});

test('HTTP 403 on every workflow is reported as a permission failure', async () => {
    const res = await resolve(respondent(403));
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'github_verification_unavailable:403');
    assert.equal(res.status, 403);
    assert.match(res.hint, /403/);
    assert.match(res.hint, /actions:read/);
    assert.notEqual(res.reason, 'no_verification_run_for_sha');
});

test('a 401 on a string status is still classified', async () => {
    const res = await resolve(async () => ({ ok: false, status: '401', body: null }));
    assert.equal(res.reason, 'github_verification_unavailable:401');
});

// ── Other non-OK responses ───────────────────────────────────────────────

test('HTTP 500 with no run data anywhere is an availability failure', async () => {
    const res = await resolve(respondent(500));
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'github_verification_unavailable:500');
    assert.match(res.hint, /no run data at all/);
});

test('HTTP 429 is reported with its own status', async () => {
    const res = await resolve(respondent(429));
    assert.equal(res.reason, 'github_verification_unavailable:429');
});

test('a repository the token cannot see (404 everywhere) is not "no run"', async () => {
    const res = await resolve(respondent(404));
    assert.equal(res.reason, 'github_verification_unavailable:404');
    assert.match(res.hint, /404/);
});

test('a network error is reported, never mistaken for an empty run list', async () => {
    const res = await resolve(throwing('EAI_AGAIN'));
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'github_verification_unavailable:0');
    assert.equal(res.status, 0);
    assert.match(res.detail, /could not be reached/);
    assert.match(res.hint, /no run data at all/);
});

test('a missing body counts as no data, not as an empty run list', async () => {
    const res = await resolve(async () => ({ ok: true, status: 200, body: null }));
    assert.equal(res.reason, 'github_verification_unavailable:0');
});

// ── Partial data: 404 tolerated, 401/403 fatal ───────────────────────────

test('a 404 for a workflow this repo does not have does not fail the resolution', async () => {
    // A list may name more than one file; a 404 for a file this repository does
    // not have must not fail the resolution while another file answers.
    const res = await resolve(perWorkflow({
        'primebot-tests.yml': { status: 200, runs: [] },
        'not-a-workflow.yml': { status: 404 },
    }), { workflowFiles: ['primebot-tests.yml', 'not-a-workflow.yml'] });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'no_verification_run_for_sha');
});

test('a 403 from the sole CI workflow is reported as a permission failure', async () => {
    const res = await resolve(perWorkflow({
        'primebot-tests.yml': { status: 403 },
    }));
    assert.equal(res.reason, 'github_verification_unavailable:403');
    assert.match(res.detail, /primebot-tests\.yml/);
});

test('extra configured workflows cannot override a failure from the sole CI workflow', async () => {
    const res = await resolve(perWorkflow({
        'primebot-tests.yml': { status: 403 },
        'b.yml': { status: 200, runs: [run({ id: 6001 })] },
    }), { workflowFiles: ['primebot-tests.yml', 'b.yml'] });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'github_verification_unavailable:403');
});

// ── The genuine "no run" case ────────────────────────────────────────────

test('an empty run list for the commit is a genuine no-run', async () => {
    const res = await resolve(respondent(200, { workflow_runs: [] }));
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'no_verification_run_for_sha');
    assert.match(res.hint, /gh workflow run primebot-tests\.yml --ref main/);
});

test('runs for other commits only is a genuine no-run', async () => {
    const res = await resolve(respondent(200, { workflow_runs: [run({ head_sha: OTHER_SHA })] }));
    assert.equal(res.reason, 'no_verification_run_for_sha');
});

test('a run list that omits workflow_runs entirely is a genuine no-run', async () => {
    const res = await resolve(async () => ({ ok: true, status: 200, body: {} }));
    assert.equal(res.reason, 'no_verification_run_for_sha');
});

test('excluding the asking run leaves no candidate → genuine no-run', async () => {
    const res = await resolve(respondent(200, { workflow_runs: [run({ id: 6002 })] }), {
        excludeRunIds: [6002],
    });
    assert.equal(res.reason, 'no_verification_run_for_sha');
});

// ── The successful and inconclusive-but-answered paths ───────────────────

test('a completed successful run resolves', async () => {
    const res = await resolve(respondent(200, { workflow_runs: [run({ id: 6003 })] }));
    assert.equal(res.ok, true);
    assert.equal(res.runId, 6003);
    assert.equal(res.workflow, 'primebot-tests.yml');
});

test('a failed run is not a success and is named with its conclusion', async () => {
    const res = await resolve(respondent(200, { workflow_runs: [run({ id: 6004, conclusion: 'failure' })] }));
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'verification_run_not_successful:failure');
});

test('a cancelled run is reported with that conclusion', async () => {
    const res = await resolve(respondent(200, { workflow_runs: [run({ id: 6005, conclusion: 'cancelled' })] }));
    assert.equal(res.reason, 'verification_run_not_successful:cancelled');
});

test('an in-progress run is waited for, then refused', async () => {
    const api = respondent(200, { workflow_runs: [run({ id: 6006, status: 'in_progress', conclusion: null })] });
    let clock = 0;
    const res = await resolve(api, {
        waitMs: 2000, pollMs: 1000,
        sleep: async (ms) => { clock += ms; },
        now: () => clock,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'verification_run_in_progress');
    assert.equal(res.runId, 6006);
    assert.ok(clock >= 2000, 'it actually waited');
});

// ── The invariant, across every failure mode ─────────────────────────────

test('no_verification_run_for_sha is never returned when GitHub returned no data', async () => {
    const failures = [
        respondent(401), respondent(403), respondent(404), respondent(500),
        respondent(429), respondent(503), throwing(), throwing('ETIMEDOUT'),
        async () => ({ ok: true, status: 200, body: null }),
        async () => null,
    ];
    for (const api of failures) {
        const res = await resolve(api);
        assert.notEqual(
            res.reason, 'no_verification_run_for_sha',
            `a failed read must never be reported as a missing run (${res.reason})`,
        );
        assert.match(res.reason, /^github_verification_unavailable:\d+$/);
        assert.ok(res.hint && res.hint.length > 10, 'the failure always carries a hint');
    }
});

// ── End to end: the operator sees it ─────────────────────────────────────

test('the receiver reports the unavailable reason to the caller', async () => {
    const reason = 'github_verification_unavailable:403';
    const receiver = createDeploymentReceiver({
        config: {
            ...resolveDeploymentConfig({
                DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1',
                DEPLOYMENT_CONTROL_SECRET: 'control-secret-value-1234',
                DEPLOYMENT_WEBHOOK_SECRET: 'webhook-secret-value-1234',
            }),
            port: 0, bind: '127.0.0.1',
        },
        coordinator: { prepareRelease: async () => ({ status: 'READY' }) },
        store: { consumeNonce: async () => true, getRelease: async () => null, audit: async () => {} },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        verifyRelease: async () => ({ ok: false, reason }),
    });
    try {
        const { port } = await new Promise((done) => {
            receiver.server.listen(0, '127.0.0.1', () => done(receiver.server.address()));
        });
        const body = JSON.stringify({
            releaseId: 'abc123def456-r20', commitSha: SHA, verificationRunId: 9001, runId: 9002,
        });
        const res = await fetch(`http://127.0.0.1:${port}/deploy/prepare`, {
            method: 'POST',
            headers: {
                'content-type': 'application/json',
                ...signRequest({ secret: 'control-secret-value-1234', body }).headers,
            },
            body,
        });
        assert.equal(res.status, 409);
        const json = await res.json();
        assert.equal(json.error, 'release_not_verified');
        assert.equal(json.reason, reason, 'the permission problem is what the operator is told');
    } finally {
        await receiver.stop();
    }
});

test('the CLI prints the reason, the detail and the hint', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'scripts', 'deploy-control.js'), 'utf8');
    const block = src.slice(src.indexOf("if (command === 'resolve-run')"), src.indexOf("if (command === 'prepare')"));
    assert.match(block, /resolved\.reason/);
    assert.match(block, /resolved\.detail/);
    assert.match(block, /resolved\.hint/);
});

// ── The credentials this fix must not disturb ────────────────────────────

test('the workflow keeps the PAT-then-automatic-token fallback and its permissions', () => {
    const src = fs.readFileSync(
        path.join(__dirname, '..', 'deploy', 'workflows', 'release-deploy.yml'), 'utf8',
    );
    // Evidence step: DEPLOYMENT_VERIFICATION_TOKEN, else the automatic token.
    assert.match(
        src,
        /id: evidence[\s\S]{0,600}GH_TOKEN:\s*\$\{\{\s*secrets\.DEPLOYMENT_VERIFICATION_TOKEN \|\| secrets\.GITHUB_TOKEN\s*\}\}/,
    );
    // Node-side verification credentials stay separate.
    assert.equal(/DEPLOYMENT_GITHUB_TOKEN[\s\S]{0,40}secrets\./.test(src), false);
    // Permissions: contents:write for the tag; actions:write for the run lookups
    // plus the one dispatch that creates a missing evidence run.
    assert.match(src, /contents: write/);
    assert.match(src, /actions: write/);
});
