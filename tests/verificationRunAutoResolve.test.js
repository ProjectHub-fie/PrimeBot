// The verification run is resolved AUTOMATICALLY — nobody types a run id.
//
// The reported failure was `release_not_verified — workflow_run_id_missing` on a
// release whose `workflow_run_id` input was left blank. Two causes, both here:
//
//   1. the optional input was IGNORED rather than validated, so a blank form was
//      fine but a stale id was silently discarded;
//   2. the DEPLOY job's idempotent re-registration called `prepare` WITHOUT the
//      evidence id, and the receiver refused it before consulting the release it
//      had already verified — `workflow_run_id_missing` after approval, even
//      though RELEASE had registered and verified the very same release.
//
// Guardrails that must survive all of this: the run must be
// `.github/workflows/primebot-tests.yml`, for the EXACT commit, `completed` and
// `successful`, and it may never be the release run itself.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');

const {
    ensureVerificationRun, resolveVerificationRun, fetchRunById,
} = require('../utils/deployment/releaseVerifier');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { resolveDeploymentConfig } = require('../utils/deployment/config');
const { signRequest } = require('../utils/deployment/auth');

const ROOT = path.join(__dirname, '..');
const SHA = 'c398625e5b9df7970a0952167ee34681727128bd';
const OTHER_SHA = 'deadbeef'.repeat(5);
const REPO = 'ProjectHub-fie/PrimeBot';
const CI = 'primebot-tests.yml';
const CONTROL = 'control-secret-value-1234';
const RELEASE_RUN_ID = 51728038419; // the release run: never evidence

/** GitHub stand-in: `runs` is what a list/search returns, by id it is exact. */
function apiStub(runs, { listStatus = 200 } = {}) {
    const state = { listed: 0, dispatched: 0, paths: [] };
    const api = async (p, token, opts = {}) => {
        state.paths.push(p);
        if ((opts && opts.method) === 'POST') {
            state.dispatched += 1;
            return { ok: true, status: 204, body: null };
        }
        const byId = Number((p.match(/actions\/runs\/(\d+)$/) || [])[1]);
        if (Number.isFinite(byId) && byId > 0) {
            const found = runs.find((r) => Number(r.id) === byId);
            return found ? { ok: true, status: 200, body: found } : { ok: false, status: 404, body: null };
        }
        if (/branches-where-head/.test(p)) return { ok: true, status: 200, body: [{ name: 'main' }] };
        if (/workflows\/.+\/runs\?/.test(p)) {
            state.listed += 1;
            if (listStatus !== 200) return { ok: false, status: listStatus, body: null };
            return { ok: true, status: 200, body: { workflow_runs: runs } };
        }
        return { ok: false, status: 404, body: null };
    };
    api.state = state;
    return api;
}

function runRecord(overrides = {}) {
    return {
        id: 51728216827,
        head_sha: SHA,
        status: 'completed',
        conclusion: 'success',
        path: `.github/workflows/${CI}`,
        repository: { full_name: REPO },
        html_url: 'https://github.com/ProjectHub-fie/PrimeBot/actions/runs/51728216827',
        created_at: '2026-12-25T04:58:02Z',
        run_started_at: '2026-12-25T04:58:02Z',
        ...overrides,
    };
}

/** A resolver driven by a fake clock, one scripted state per list call. */
function ensure(overrides = {}) {
    let clock = 0;
    const logs = [];
    return ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, dispatch: true,
        excludeRunIds: [RELEASE_RUN_ID], waitMs: 60_000, pollMs: 1000,
        now: () => clock, sleep: async (ms) => { clock += ms; },
        log: (line) => logs.push(line),
        ...overrides,
    }).then((result) => ({ result, logs }));
}

// ── 1. Automatic successful resolution ───────────────────────────────────

test('a completed successful CI run for the exact SHA is resolved with no dispatch', async () => {
    const api = apiStub([runRecord()]);
    const { result, logs } = await ensure({ api });

    assert.equal(result.ok, true);
    assert.equal(result.runId, 51728216827);
    assert.equal(result.workflow, CI);
    assert.equal(api.state.dispatched, 0, 'no extra run was created');
    assert.equal(result.dispatched, undefined);
    assert.ok(logs.some(l => /primebot-tests\.yml/.test(l)), 'the workflow is visible in the log');
});

// ── 2. Exact-SHA matching ────────────────────────────────────────────────

test('a successful run for a different commit is never used', async () => {
    const api = apiStub([runRecord({ id: 8001, head_sha: OTHER_SHA })]);
    const { result } = await ensure({ api, waitMs: 0 });

    // Nothing matches this SHA, so the resolver dispatches and then reports that
    // the new run never appeared — it must never hand back the other commit's run.
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'dispatched_run_not_found');
    assert.equal(api.state.dispatched, 1);
});

test('a preferred run for a different commit is ignored and resolution continues', async () => {
    const api = apiStub([runRecord({ id: 8002, head_sha: OTHER_SHA })]);
    const { result, logs } = await ensure({
        api, preferredRunId: 8002,
        // the correct run shows up on the second list, after the dispatch
        resolve: null,
    });
    assert.equal(api.state.dispatched, 1, 'the unusable override did not block dispatch');
    assert.ok(logs.some(l => /is for deadbeefdead, not c398625e5b9d/.test(l)),
        `the reason is logged: ${logs.join(' | ')}`);
    assert.equal(result.ok, false, 'no successful run appeared in the stub');
});

// ── 3. Automatic dispatch and polling ────────────────────────────────────

test('a missing run is dispatched, then polled until it appears', async () => {
    // The list is empty until the dispatch has happened, then the run appears
    // queued, then completes.
    const runs = [];
    const api = apiStub(runs);
    const originalApi = api;
    let listCalls = 0;
    const scripted = async (p, token, opts = {}) => {
        if (/workflows\/.+\/runs\?/.test(p)) {
            listCalls += 1;
            if (listCalls <= 1) return { ok: true, status: 200, body: { workflow_runs: [] } };
            return {
                ok: true,
                status: 200,
                body: {
                    workflow_runs: [runRecord({
                        id: 9001,
                        status: listCalls < 4 ? 'in_progress' : 'completed',
                        conclusion: listCalls < 4 ? null : 'success',
                    })],
                },
            };
        }
        return originalApi(p, token, opts);
    };
    const { result } = await ensure({ api: scripted, dispatchRef: 'main' });

    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.runId, 9001, 'the dispatched run id is returned');
    assert.equal(result.dispatched.workflow, CI);
    assert.equal(result.dispatched.ref, 'main');
    assert.ok(listCalls >= 4, `polled until completion (${listCalls} list calls)`);
});

// ── 4. Failed CI is rejected ─────────────────────────────────────────────

test('a failed CI run is rejected with verification_run_failed', async () => {
    const api = apiStub([runRecord({ id: 9100, conclusion: 'failure' })]);
    const { result } = await ensure({ api });

    assert.equal(result.ok, false);
    assert.equal(result.code, 'verification_run_failed');
    assert.equal(result.reason, 'verification_run_not_successful:failure');
    assert.equal(result.runId, 9100);
    assert.equal(api.state.dispatched, 0, 'a failed run is not papered over by dispatching another');
});

test('every non-success conclusion is refused', async () => {
    for (const conclusion of ['failure', 'cancelled', 'timed_out', 'startup_failure']) {
        const api = apiStub([runRecord({ conclusion })]);
        const { result } = await ensure({ api });
        assert.equal(result.ok, false, conclusion);
        assert.equal(result.code, 'verification_run_failed', conclusion);
        assert.equal(result.reason, `verification_run_not_successful:${conclusion}`);
    }
});

// ── 5. In-progress CI ────────────────────────────────────────────────────

test('an in-progress run is waited for and never reported as success', async () => {
    const api = apiStub([runRecord({ id: 9200, status: 'in_progress', conclusion: null })]);
    const { result } = await ensure({ api, waitMs: 3000 });

    assert.equal(result.ok, false);
    assert.equal(result.code, 'verification_run_in_progress');
    assert.equal(result.reason, 'verification_run_in_progress');
    assert.equal(result.runId, 9200);
    assert.equal(api.state.dispatched, 0);
});

test('a run that completes while polling is accepted', async () => {
    let listCalls = 0;
    const api = async (p, token, opts = {}) => {
        if (/workflows\/.+\/runs\?/.test(p)) {
            listCalls += 1;
            const finished = listCalls >= 3;
            return {
                ok: true,
                status: 200,
                body: {
                    workflow_runs: [runRecord({
                        id: 9300,
                        status: finished ? 'completed' : 'in_progress',
                        conclusion: finished ? 'success' : null,
                    })],
                },
            };
        }
        return { ok: false, status: 404, body: null };
    };
    const { result } = await ensure({ api, waitMs: 30_000 });
    assert.equal(result.ok, true);
    assert.equal(result.runId, 9300);
    assert.ok(listCalls >= 3, 'it actually waited');
});

// ── 6/9. API failures are not "missing run" ──────────────────────────────

test('a GitHub API failure is reported as unavailable, not as a missing run', async () => {
    const api = apiStub([], { listStatus: 503 });
    const { result } = await ensure({ api, waitMs: 0 });
    assert.equal(result.ok, false);
    assert.match(result.reason, /github_verification_unavailable/);
    assert.notEqual(result.reason, 'no_verification_run_for_sha');
    assert.equal(api.state.dispatched, 0, 'a broken lookup never triggers a dispatch');
});

test('an auth failure (401) is reported with its status', async () => {
    const api = apiStub([], { listStatus: 401 });
    const { result } = await ensure({ api, waitMs: 0 });
    assert.equal(result.ok, false);
    assert.match(result.reason, /401/);
});

test('fetchRunById reports the API status instead of pretending the run is absent', async () => {
    const api = async () => ({ ok: false, status: 403, body: null });
    const res = await fetchRunById({ repo: REPO, token: 't', runId: 123, api });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'github_verification_unavailable:403');
});

// ── 7. The optional input can narrow but never widen ─────────────────────

test('a valid preferred run is used without listing or dispatching', async () => {
    const api = apiStub([runRecord({ id: 9400 })]);
    const { result, logs } = await ensure({ api, preferredRunId: 9400 });
    assert.equal(result.ok, true);
    assert.equal(result.runId, 9400);
    assert.equal(result.reused, true);
    assert.equal(api.state.dispatched, 0);
    assert.equal(api.state.listed, 0, 'the id was used directly');
    assert.ok(logs.some(l => /using preferred run 9400/.test(l)));
});

test('the release run id is never accepted as its own evidence', async () => {
    const api = apiStub([runRecord({ id: RELEASE_RUN_ID })]);
    const { result, logs } = await ensure({ api, preferredRunId: RELEASE_RUN_ID, waitMs: 0 });
    assert.equal(result.runId, undefined, 'the release run is not returned as evidence');
    assert.ok(logs.some(l => /a run cannot verify itself/.test(l)), logs.join(' | '));
});

test('a preferred run that is the wrong workflow or unfinished is ignored', async () => {
    // A release-deploy.yml run offered as the override: rejected by the override
    // check AND by the list filter, so nothing is dispatched from it and no
    // evidence is found.
    const wrongWorkflow = apiStub([runRecord({ id: 9500, path: '.github/workflows/release-deploy.yml' })]);
    const a = await ensure({ api: wrongWorkflow, preferredRunId: 9500, waitMs: 0 });
    assert.equal(a.result.ok, false);
    assert.ok(a.logs.some(l => /not primebot-tests\.yml/.test(l)), a.logs.join(' | '));
    // The release workflow is not CI evidence: with no primebot-tests run for
    // this SHA the resolver dispatches one and finds nothing (zero wait window).
    assert.equal(a.result.reason, 'dispatched_run_not_found',
        'a release-deploy run must never be accepted as CI evidence');

    // An in-progress override is not evidence either: it is waited for, and the
    // resolver reports the run as still in progress rather than as a success.
    const unfinished = apiStub([runRecord({ id: 9501, status: 'in_progress', conclusion: null })]);
    const b = await ensure({ api: unfinished, preferredRunId: 9501, waitMs: 0 });
    assert.equal(b.result.ok, false);
    assert.ok(b.logs.some(l => /not completed\/success/.test(l)), b.logs.join(' | '));
    assert.equal(b.result.code, 'verification_run_in_progress');
});

// ── 8. Registration: the id in the payload, and the retry that lacked it ──

function configFor() {
    return {
        ...resolveDeploymentConfig({
            DEPLOYMENT_ENABLED: 'true',
            NODE_ROLE: 'sn1',
            DEPLOYMENT_CONTROL_SECRET: CONTROL,
            DEPLOYMENT_WEBHOOK_SECRET: 'webhook-secret-value-1234',
        }),
        port: 0,
        bind: '127.0.0.1',
    };
}

/** A real receiver over a fake coordinator + an in-memory release store. */
function receiverWith({ verifier, stored = null } = {}) {
    const prepared = [];
    const asked = [];
    const receiver = createDeploymentReceiver({
        config: configFor(),
        coordinator: {
            prepareRelease: async (p) => {
                prepared.push(p);
                return { status: 'READY', testsPassed: true, workflowRunId: p.workflowRunId };
            },
        },
        store: {
            consumeNonce: async () => true,
            getRelease: async () => stored,
            audit: async () => {},
        },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        verifyRelease: verifier || (async (opts) => { asked.push(opts); return { ok: true }; }),
    });
    receiver.prepared = prepared;
    receiver.asked = asked;
    return receiver;
}

async function postPrepare(receiver, payload) {
    const { port } = await new Promise((resolve) => {
        receiver.server.listen(0, '127.0.0.1', () => resolve(receiver.server.address()));
    });
    const body = JSON.stringify(payload);
    const res = await fetch(`http://127.0.0.1:${port}/deploy/prepare`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...signRequest({ secret: CONTROL, body }).headers },
        body,
    });
    return { status: res.status, body: await res.json() };
}

test('a first registration without an evidence id is still refused before anything is verified', async () => {
    const receiver = receiverWith();
    try {
        const res = await postPrepare(receiver, { releaseId: 'abc123def456-r20', commitSha: SHA });
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'release_not_verified');
        assert.equal(res.body.reason, 'workflow_run_id_missing');
        assert.equal(receiver.asked.length, 0, 'GitHub is not consulted without an id');
        assert.equal(receiver.prepared.length, 0, 'nothing was registered');
    } finally {
        await receiver.stop();
    }
});

test('the post-approval re-registration reuses the stored run instead of workflow_run_id_missing', async () => {
    // The production bug: DEPLOY called prepare without --verification-run-id.
    const receiver = receiverWith({
        stored: { releaseId: 'abc123def456-r21', commitSha: SHA, workflowRunId: 51728216827, status: 'READY' },
    });
    try {
        const res = await postPrepare(receiver, {
            releaseId: 'abc123def456-r21', commitSha: SHA, runId: RELEASE_RUN_ID,
        });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        assert.equal(receiver.asked.length, 1, 'the stored run is STILL re-verified against GitHub');
        assert.equal(receiver.asked[0].workflowRunId, 51728216827);
        assert.equal(receiver.prepared[0].workflowRunId, 51728216827, 'the id survives re-registration');
    } finally {
        await receiver.stop();
    }
});

test('stored evidence for a DIFFERENT commit is not reused', async () => {
    const receiver = receiverWith({
        stored: { releaseId: 'abc123def456-r22', commitSha: OTHER_SHA, workflowRunId: 51728216827, status: 'READY' },
    });
    try {
        const res = await postPrepare(receiver, { releaseId: 'abc123def456-r22', commitSha: SHA });
        assert.equal(res.status, 409);
        assert.equal(res.body.reason, 'workflow_run_id_missing');
        assert.equal(receiver.prepared.length, 0);
    } finally {
        await receiver.stop();
    }
});

test('the failed-CI code reaches the caller', async () => {
    const receiver = receiverWith({
        verifier: async () => ({
            ok: false, code: 'verification_run_failed', reason: 'verification_run_not_successful:failure',
        }),
    });
    try {
        const res = await postPrepare(receiver, {
            releaseId: 'abc123def456-r23', commitSha: SHA, verificationRunId: 9100,
        });
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'release_not_verified');
        assert.equal(res.body.code, 'verification_run_failed');
        assert.equal(res.body.reason, 'verification_run_not_successful:failure');
        assert.equal(res.body.runId, 9100);
    } finally {
        await receiver.stop();
    }
});

test('deploy-control prepare sends the id under the receiver\'s canonical field', async () => {
    const receiver = receiverWith();
    try {
        const { port } = await new Promise((resolve) => {
            receiver.server.listen(0, '127.0.0.1', () => resolve(receiver.server.address()));
        });
        const res = await runCli([
            'prepare', '--url', `http://127.0.0.1:${port}`,
            '--release-id', 'abc123def456-r24', '--sha', SHA,
            '--run-id', String(RELEASE_RUN_ID),
            '--verification-run-id', '51728216827',
            '--verification-workflow', CI,
        ], { DEPLOYMENT_CONTROL_SECRET: CONTROL, DEPLOYMENT_WEBHOOK_SECRET: 'webhook-secret-value-1234' });

        assert.equal(res.code, 0, `${res.stdout}\n${res.stderr}`);
        assert.equal(receiver.prepared.length, 1);
        assert.equal(receiver.prepared[0].workflowRunId, 51728216827,
            'the payload carries verificationRunId, which the receiver reads');
        assert.equal(receiver.prepared[0].registeredByRunId, RELEASE_RUN_ID);
    } finally {
        await receiver.stop();
    }
});

/** Run scripts/deploy-control.js with a clean environment. */
function runCli(args, env = {}) {
    return new Promise((resolve) => {
        execFile(
            process.execPath,
            [path.join(ROOT, 'scripts', 'deploy-control.js'), ...args],
            {
                cwd: ROOT,
                timeout: 20_000,
                env: {
                    PATH: process.env.PATH, HOME: process.env.HOME,
                    GITHUB_TOKEN: '', GH_TOKEN: '', DEPLOYMENT_GITHUB_TOKEN: '',
                    DEPLOYMENT_ENABLED: '', ...env,
                },
            },
            (err, stdout, stderr) => resolve({
                code: err ? (typeof err.code === 'number' ? err.code : -1) : 0,
                stdout: String(stdout || ''), stderr: String(stderr || ''),
            }),
        );
    });
}

// ── The workflow must not depend on a human-supplied id ──────────────────

test('the release workflow keeps the input optional and passes it as a preference', () => {
    const workflow = fs.readFileSync(path.join(ROOT, '.github/workflows/release-deploy.yml'), 'utf8');
    const inputs = workflow.slice(workflow.indexOf('  workflow_dispatch:'), workflow.indexOf('run-name:'));
    assert.match(inputs, /verification_run_id:/);
    assert.match(inputs, /required: false/);
    assert.match(inputs, /default: ''/);
    assert.match(inputs, /resolved automatically/);

    // RELEASE resolves it automatically; the input is a validated preference.
    assert.match(workflow, /--prefer-run-id "\$\{EXPLICIT_RUN_ID:-\}"/);
    assert.match(workflow, /--exclude-run-id "\$\{\{\s*github\.run_id\s*\}\}"/);
    // ...and never uses its own run id as the evidence id.
    assert.equal(/--verification-run-id "\$\{\{\s*github\.run_id\s*\}\}"/.test(workflow), false);
});

test('the post-approval re-registration passes the resolved id', () => {
    const workflow = fs.readFileSync(path.join(ROOT, '.github/workflows/release-deploy.yml'), 'utf8');
    const start = workflow.indexOf('Ensure the release is registered and READY');
    assert.notEqual(start, -1);
    const step = workflow.slice(start, workflow.indexOf('- name:', start + 10));
    assert.match(step, /--verification-run-id "\$VERIFICATION_RUN_ID"/);
    assert.match(step, /VERIFICATION_RUN_ID: \$\{\{ needs\.release\.outputs\.verification_run_id \}\}/);
    assert.match(step, /VERIFICATION_WORKFLOW: \$\{\{ needs\.release\.outputs\.verification_workflow \}\}/);
    // The release job must publish that output for the handoff to exist.
    assert.match(workflow, /verification_run_id: \$\{\{ steps\.evidence\.outputs\.verification_run_id \}\}/);
});

test('exact-SHA, success-only and the approval/rollout gates are untouched', () => {
    const workflow = fs.readFileSync(path.join(ROOT, '.github/workflows/release-deploy.yml'), 'utf8');
    assert.match(workflow, /--sha "\$COMMIT_SHA"/);
    assert.match(workflow, /--require-main/);
    assert.match(workflow, /environment:\s*\n\s*name: production/);
    assert.match(workflow, /deploy-rollout\.js/);
    // The verification policy itself lives on the node, not in the workflow.
    const { DEFAULT_VERIFICATION_WORKFLOWS } = require('../utils/deployment/releaseVerifier');
    assert.deepEqual(DEFAULT_VERIFICATION_WORKFLOWS, ['primebot-tests.yml']);
});
