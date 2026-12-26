// Release preparation must never verify its own workflow run.
//
// The production failure was `release_not_verified —
// workflow_run_not_successful:in_progress`: RELEASE passed `github.run_id` as
// the run that "must already have concluded success", but that id names the run
// doing the registering, which is by definition still running. GitHub can only
// ever answer `in_progress`, so registration could never succeed.
//
// The fix separates two facts that were conflated:
//
//   * EVIDENCE   — a DIFFERENT run that already finished successfully for the
//                  same commit; this is what the fleet verifies;
//   * PROVENANCE — the run doing the registering; recorded, never asserted to
//                  be successful.
//
// Nothing here weakens verification: an unfinished run is still refused, an
// `in_progress` run is never accepted as success, the SHA must match, the
// repository must match, and the workflow must be one the node allows.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const {
    verifyReleaseRun, resolveVerificationRun, workflowMatcher, DEFAULT_VERIFICATION_WORKFLOWS,
    githubJson,
} = require('../utils/deployment/releaseVerifier');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { resolveDeploymentConfig } = require('../utils/deployment/config');
const { signRequest, verifyRequest } = require('../utils/deployment/auth');

const SHA = 'a'.repeat(40);
const OTHER_SHA = 'b'.repeat(40);
const REPO = 'ProjectHub-fie/PrimeBot';
const CONTROL = 'control-secret-value-1234';

/** A GitHub API stub returning canned runs, recording the paths asked for. */
function apiStub(runs, { fail = false } = {}) {
    const api = async (p) => {
        api.calls.push(p);
        if (fail) return { ok: false, status: 500, body: null };
        const id = Number((p.match(/actions\/runs\/(\d+)$/) || [])[1]);
        if (Number.isFinite(id) && id > 0) {
            const found = runs.find((r) => Number(r.id) === id);
            return found ? { ok: true, status: 200, body: found } : { ok: false, status: 404, body: null };
        }
        return { ok: true, status: 200, body: { workflow_runs: runs } };
    };
    api.calls = [];
    return api;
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

// ── 1. verifyReleaseRun: the strict rules ────────────────────────────────

test('a completed successful run for the commit verifies', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1001, commitSha: SHA, api: apiStub([run()]),
        workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
    });
    assert.equal(res.ok, true);
    assert.equal(res.run.conclusion, 'success');
    assert.equal(res.run.workflow, 'primebot-tests.yml');
});

test('an in_progress run is refused, never treated as success', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1002, commitSha: SHA, api: apiStub([
            run({ id: 1002, status: 'in_progress', conclusion: null }),
        ]),
        workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_not_successful:in_progress');
});

test('a completed run that failed is refused', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1003, commitSha: SHA,
        api: apiStub([run({ id: 1003, conclusion: 'failure' })]),
        workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_not_successful:failure');
});

test('a missing run id is refused', async () => {
    for (const value of [null, undefined, '', 0, -1, 'abc']) {
        const res = await verifyReleaseRun({
            repo: REPO, token: 't', workflowRunId: value, commitSha: SHA, api: apiStub([run()]),
        });
        assert.equal(res.ok, false, `run id ${JSON.stringify(value)}`);
        assert.equal(res.reason, 'workflow_run_id_missing');
    }
});

test('a run for a different commit is refused', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1004, commitSha: SHA,
        api: apiStub([run({ id: 1004, head_sha: OTHER_SHA })]),
        workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_sha_mismatch');
});

test('a run from a different repository is refused', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1005, commitSha: SHA,
        api: apiStub([run({ id: 1005, repository: { full_name: 'someone/else' } })]),
        workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_wrong_repository');
});

test('a run of a workflow the node does not allow is refused', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1006, commitSha: SHA,
        api: apiStub([run({ id: 1006, path: '.github/workflows/whatever.yml' })]),
        workflowFile: DEFAULT_VERIFICATION_WORKFLOWS,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_wrong_workflow');
});

test('the current release workflow cannot serve as evidence, even while it is in progress', async () => {
    const res = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1007, commitSha: SHA,
        api: apiStub([run({
            id: 1007, path: '.github/workflows/release-deploy.yml',
            status: 'in_progress', conclusion: null,
        })]),
        workflowFile: ['release-deploy.yml'],
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_wrong_workflow');
    assert.equal(res.run.status, 'in_progress');
});

test('missing repository or workflow metadata is not accepted as evidence', async () => {
    const missingRepository = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1008, commitSha: SHA,
        api: apiStub([run({ id: 1008, repository: null })]),
    });
    assert.equal(missingRepository.reason, 'workflow_run_repository_missing');

    const missingWorkflow = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: 1009, commitSha: SHA,
        api: apiStub([run({ id: 1009, path: null })]),
    });
    assert.equal(missingWorkflow.reason, 'workflow_run_workflow_missing');
});

test('GitHub verification emits sanitized request and decision diagnostics', async () => {
    const events = [];
    const api = apiStub([run()]);
    const result = await verifyReleaseRun({
        repo: REPO, token: 'private-token-value', workflowRunId: 1001, commitSha: SHA,
        api, diag: (event) => events.push(event),
    });
    assert.equal(result.ok, true);
    const decision = events.find((event) => event.type === 'github_verification_decision');
    assert.equal(decision.decision, 'accept');
    assert.equal(decision.expectedSha, SHA);
    assert.equal(decision.actual.headSha, SHA);
    assert.equal(JSON.stringify(events).includes('private-token-value'), false);
});

test('GitHub HTTP diagnostics include bounded response/error context without the token', async () => {
    const originalFetch = global.fetch;
    try {
        const events = [];
        global.fetch = async (_url, init) => {
            assert.equal(init.method, 'GET');
            return new Response('{"message":"private-token-value was rejected"}', { status: 403 });
        };
        const denied = await githubJson('/repos/ProjectHub-fie/PrimeBot/actions/runs/10', 'private-token-value', {
            diag: (event) => events.push(event), check: 'release_run',
        });
        assert.equal(denied.status, 403);
        assert.equal(events[0].endpointHost, 'api.github.com');
        assert.equal(events[0].method, 'GET');
        assert.ok(events[0].durationMs >= 0);
        assert.match(events[0].responseBody, /\[REDACTED\]/);
        assert.equal(JSON.stringify(events).includes('private-token-value'), false);

        global.fetch = async (_url, init) => new Promise((_resolve, reject) => {
            init.signal.addEventListener('abort', () => {
                const error = new Error('operation aborted');
                error.name = 'AbortError';
                error.cause = Object.assign(new Error('socket timeout'), { code: 'ETIMEDOUT' });
                reject(error);
            }, { once: true });
        });
        const failures = [];
        const timedOut = await githubJson('/repos/ProjectHub-fie/PrimeBot/actions/runs/11', 'private-token-value', {
            diag: (event) => failures.push(event), check: 'release_run', timeoutMs: 5,
        });
        assert.equal(timedOut.timedOut, true);
        assert.equal(failures[0].error.code, 'ETIMEDOUT');
        assert.equal(failures[0].error.timeoutMs, 5);
        assert.equal(failures[0].error.timedOut, true);
    } finally {
        global.fetch = originalFetch;
    }
});

// ── 2. resolveVerificationRun: choose the evidence safely ────────────────

test('the newest completed success for the commit is selected', async () => {
    const api = apiStub([
        run({ id: 2001, created_at: '2026-12-24T08:00:00Z', run_started_at: '2026-12-24T08:00:00Z' }),
        run({ id: 2002, created_at: '2026-12-24T09:00:00Z', run_started_at: '2026-12-24T09:00:00Z' }),
    ]);
    const res = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: ['primebot-tests.yml'], api,
    });
    assert.equal(res.ok, true);
    assert.equal(res.runId, 2002, 'newest run for the commit');
    assert.equal(res.workflow, 'primebot-tests.yml');
});

test('an in-flight newest run is waited for, then used', async () => {
    let polls = 0;
    const api = async () => {
        polls += 1;
        const body = polls === 1
            ? [run({ id: 3001, status: 'in_progress', conclusion: null })]
            : [run({ id: 3001 })];
        return { ok: true, status: 200, body: { workflow_runs: body } };
    };
    let clock = 0;
    const res = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: ['primebot-tests.yml'], api,
        waitMs: 60_000, pollMs: 1000,
        sleep: async (ms) => { clock += ms; },
        now: () => clock,
    });
    assert.equal(res.ok, true);
    assert.equal(res.runId, 3001);
    assert.equal(polls, 2, 'polled until the run finished');
});

test('an in-flight run that never finishes is refused, not assumed', async () => {
    const api = apiStub([run({ id: 3002, status: 'in_progress', conclusion: null })]);
    let clock = 0;
    const res = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: ['primebot-tests.yml'], api,
        waitMs: 5000, pollMs: 1000,
        sleep: async (ms) => { clock += ms; },
        now: () => clock,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'verification_run_in_progress');
    assert.match(res.hint, /cannot verify itself/);
});

test('a failed newest run is not replaced by an older pass', async () => {
    const api = apiStub([
        run({ id: 4001, created_at: '2026-12-24T08:00:00Z', run_started_at: '2026-12-24T08:00:00Z' }),
        run({
            id: 4002, conclusion: 'failure',
            created_at: '2026-12-24T09:00:00Z', run_started_at: '2026-12-24T09:00:00Z',
        }),
    ]);
    const res = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: ['primebot-tests.yml'], api,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'verification_run_not_successful:failure');
    assert.equal(res.runId, 4002);
});

test('no run for the commit is reported with the command that creates one', async () => {
    const res = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: ['primebot-tests.yml'], api: apiStub([]),
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'no_verification_run_for_sha');
    assert.match(res.hint, /gh workflow run primebot-tests\.yml/);
});

test('a run for a different commit is ignored when resolving', async () => {
    const res = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: ['primebot-tests.yml'],
        api: apiStub([run({ id: 5001, head_sha: OTHER_SHA })]),
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'no_verification_run_for_sha');
});

test('the resolver needs a token, a repo and a valid sha', async () => {
    const api = apiStub([run()]);
    assert.equal((await resolveVerificationRun({ repo: REPO, token: '', commitSha: SHA, api })).reason,
        'github_token_unconfigured');
    assert.equal((await resolveVerificationRun({ repo: '', token: 't', commitSha: SHA, api })).reason,
        'github_repo_unconfigured');
    assert.equal((await resolveVerificationRun({ repo: REPO, token: 't', commitSha: 'nope', api })).reason,
        'invalid_commit_sha');
    // An empty list cannot switch verification off: it falls back to the single
    // CI workflow instead of searching nothing and reporting "no run".
    const fallback = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, workflowFiles: [], api,
    });
    assert.equal(fallback.ok, true);
    assert.equal(fallback.runId, 1001);
});

test('the asking run is excluded, so it can never wait for itself', async () => {
    // The CI workflow is the only evidence workflow (release-deploy.yml is
    // stripped by the sole-candidate policy), so this uses real CI runs.
    const ciRun = (overrides = {}) => run({
        path: '.github/workflows/primebot-tests.yml', ...overrides,
    });
    const api = apiStub([
        ciRun({ id: 8001, created_at: '2026-12-24T09:00:00Z', run_started_at: '2026-12-24T09:00:00Z' }),
        ciRun({
            id: 8002, status: 'in_progress', conclusion: null,
            created_at: '2026-12-24T10:00:00Z', run_started_at: '2026-12-24T10:00:00Z',
        }),
    ]);
    // With the current run excluded, the earlier completed success is the
    // evidence — no 7-minute wait for a run that is waiting for itself.
    const excluded = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, excludeRunIds: [8002], api, waitMs: 0,
    });
    assert.equal(excluded.ok, true);
    assert.equal(excluded.runId, 8001);

    // Without the exclusion the resolver would sit on itself and time out —
    // which is the failure mode this guards.
    const included = await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, waitMs: 0,
    });
    assert.equal(included.ok, false);
    assert.equal(included.reason, 'verification_run_in_progress');
});

test('a run of another workflow is never CI evidence, whatever the endpoint returns', async () => {
    // The API scopes a runs list to its workflow; this asserts the resolver does
    // not rely on that alone (a rename or an intermediary must not slip the
    // release workflow in as evidence).
    const api = apiStub([run({ id: 8100, path: '.github/workflows/release-deploy.yml' })]);
    const res = await resolveVerificationRun({ repo: REPO, token: 't', commitSha: SHA, api, waitMs: 0 });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_wrong_workflow');
});

// ── 3. The receiver: evidence in, provenance recorded ────────────────────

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

function receiverWith(verifier) {
    const prepared = [];
    const receiver = createDeploymentReceiver({
        config: configFor(),
        coordinator: {
            prepareRelease: async (p) => {
                prepared.push(p);
                return { status: 'READY', testsPassed: true, workflowRunId: p.workflowRunId };
            },
        },
        store: {
            consumeNonce: async () => true, getRelease: async () => null, audit: async () => {},
        },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        verifyRelease: verifier,
    });
    receiver.prepared = prepared;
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

test('the receiver verifies the evidence run and records the registering run separately', async () => {
    const seen = [];
    const receiver = receiverWith(async (args) => {
        seen.push(args);
        return { ok: true, tag: 'release-abc', run: { conclusion: 'success' } };
    });
    try {
        const res = await postPrepare(receiver, {
            releaseId: 'abc123def456-r9',
            commitSha: SHA,
            verificationRunId: 7002,
            verificationWorkflow: 'primebot-tests.yml',
            runId: 7003,
        });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        assert.equal(seen[0].workflowRunId, 7002, 'the evidence run is what GitHub is asked about');
        assert.equal(receiver.prepared[0].workflowRunId, 7002, 'the release records the verified run');
        assert.equal(receiver.prepared[0].registeredByRunId, 7003, 'provenance is kept');
        assert.equal(res.body.verificationRunId, 7002);
        assert.equal(res.body.registeredByRunId, 7003);
    } finally {
        await receiver.stop();
    }
});

test('the receiver refuses an in-progress evidence run', async () => {
    const receiver = receiverWith(async () => ({
        ok: false, reason: 'workflow_run_not_successful:in_progress',
    }));
    try {
        const res = await postPrepare(receiver, {
            releaseId: 'abc123def456-r10', commitSha: SHA, verificationRunId: 7004, runId: 7005,
        });
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'release_not_verified');
        assert.match(res.body.reason, /in_progress/);
        assert.equal(receiver.prepared.length, 0, 'nothing was registered');
    } finally {
        await receiver.stop();
    }
});

test('the receiver refuses registration with no evidence run at all', async () => {
    let called = false;
    const receiver = receiverWith(async () => { called = true; return { ok: true }; });
    try {
        const res = await postPrepare(receiver, { releaseId: 'abc123def456-r11', commitSha: SHA });
        assert.equal(res.status, 409);
        assert.equal(res.body.reason, 'workflow_run_id_missing');
        assert.equal(called, false, 'GitHub is not even consulted');
    } finally {
        await receiver.stop();
    }
});

test('the receiver refuses an evidence workflow outside its allowlist', async () => {
    let called = false;
    const receiver = receiverWith(async () => { called = true; return { ok: true }; });
    try {
        const res = await postPrepare(receiver, {
            releaseId: 'abc123def456-r12', commitSha: SHA,
            verificationRunId: 7006, verificationWorkflow: 'totally-unrelated.yml',
        });
        assert.equal(res.status, 400);
        assert.equal(res.body.error, 'invalid_verification_workflow');
        assert.ok(Array.isArray(res.body.allowed) && res.body.allowed.includes('primebot-tests.yml'));
        assert.equal(called, false);
    } finally {
        await receiver.stop();
    }
});

test('the evidence workflow allowlist is the CI workflow only', () => {
    const cfg = configFor();
    // Exactly one workflow, and never the release workflow that registers it.
    assert.deepEqual(cfg.verificationWorkflows, ['primebot-tests.yml']);
    const overridden = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', DEPLOYMENT_WEBHOOK_SECRET: 'x'.repeat(24),
        DEPLOYMENT_VERIFICATION_WORKFLOWS: 'a.yml, b.yml',
    });
    assert.deepEqual(overridden.verificationWorkflows, ['primebot-tests.yml']);
    // Runtime configuration cannot widen the evidence policy.
    assert.deepEqual(resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', DEPLOYMENT_WEBHOOK_SECRET: 'x'.repeat(24),
        DEPLOYMENT_VERIFICATION_WORKFLOWS: 'release-deploy.yml,other.yml',
    }).verificationWorkflows, ['primebot-tests.yml']);
    assert.equal(workflowMatcher(['a.yml'])('.github/workflows/a.yml'), true);
    assert.equal(workflowMatcher(['a.yml'])('.github/workflows/b.yml'), false);
});

// ── 4. The workflow wiring ───────────────────────────────────────────────

const workflowPath = path.join(__dirname, '..', 'deploy', 'workflows', 'release-deploy.yml');
const workflowSource = () => fs.readFileSync(workflowPath, 'utf8');

test('registration never sends this run as the verification run', () => {
    const src = workflowSource();
    assert.equal(
        /--verification-run-id\s+"?\$\{\{\s*github\.run_id/.test(src), false,
        'this run cannot be its own evidence',
    );
    assert.match(src, /--verification-run-id "\$VERIFICATION_RUN_ID"/);
    assert.match(src, /--verification-workflow "\$VERIFICATION_WORKFLOW"/);
    assert.match(src, /id: evidence/);
    assert.match(src, /scripts\/deploy-control\.js resolve-run/);
    // The current run must be excluded from its own candidate list.
    assert.match(src, /resolve-run[\s\S]{0,200}--exclude-run-id "\$\{\{\s*github\.run_id\s*\}\}"/);
    assert.match(src, /--run-id "\$\{\{\s*github\.run_id\s*\}\}"/);
});

test('the evidence step runs before the tag and the registration', () => {
    const src = workflowSource();
    const step = src.indexOf('id: evidence');
    const tag = src.indexOf('git tag -f');
    const register = src.indexOf('deploy-control.js prepare');
    assert.ok(step > 0 && tag > 0 && register > 0);
    assert.ok(step < register, 'evidence is resolved before registration');
    assert.ok(tag < register, 'the tag is created before registration');
});

test('both verification calls use the evidence run', () => {
    const src = workflowSource();
    const calls = src.match(/node scripts\/release-verify\.js[\s\S]{0,320}?--require-main/g) || [];
    assert.equal(calls.length, 2, 'Section 1 and the post-approval re-check');
    for (const call of calls) {
        assert.match(call, /--verification-run-id/);
        assert.equal(/--run-id\s+"?\$\{\{\s*github\.run_id/.test(call), false);
    }
});

test('the manual approval gate and the serial rollout are untouched', () => {
    const src = workflowSource();
    assert.match(src, /environment:\s*\n\s*name: production/);
    assert.match(src, /deploy-rollout\.js/);
    assert.match(src, /--expect-ready/);
    const on = src.slice(src.indexOf('\non:'), src.indexOf('\nrun-name:'));
    assert.match(on, /workflow_dispatch:/);
    assert.equal(/^\s{2}(push|pull_request|workflow_run|schedule):/m.test(on), false);
});

test('the installed workflow matches its canonical source', () => {
    const installed = fs.readFileSync(
        path.join(__dirname, '..', '.github', 'workflows', 'release-deploy.yml'), 'utf8',
    );
    assert.equal(installed, workflowSource(), 'run scripts/install-workflows.js');
});

// ── 5. Signing is untouched by this change ───────────────────────────────

test('evidence separation did not change how a request is signed', () => {
    const body = JSON.stringify({ verificationRunId: 1, runId: 2 });
    const signed = signRequest({ secret: CONTROL, body });
    const verify = (secret) => verifyRequest({
        secret, body,
        timestamp: signed.headers['x-primebot-timestamp'],
        nonce: signed.headers['x-primebot-nonce'],
        signature: signed.headers['x-primebot-signature'],
    });
    assert.equal(verify(CONTROL).ok, true);
    assert.equal(verify('some-other-secret-value-1').ok, false);
});
