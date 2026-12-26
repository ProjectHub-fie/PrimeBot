// CI verification: ONE candidate workflow, and evidence that is never this run.
//
// The repository has exactly two workflows:
//
//   .github/workflows/primebot-tests.yml   — the CI workflow (evidence)
//   .github/workflows/release-deploy.yml   — the release workflow (never evidence)
//
// `release-deploy.yml` cannot prove a commit passed CI: it is the run being
// prepared, and while it executes it cannot verify itself. That is the original
// `workflow_run_not_successful:in_progress` failure. It is now excluded
// structurally, so no default, environment variable or client request can put it
// back into the candidate set.
//
// `primebot-tests.yml` is dispatch-only, so a commit often has no run at all.
// `ensureVerificationRun` therefore dispatches it on the branch that has the
// commit as its head, waits for the run to appear and finish, and only then
// answers — with `status === 'completed'` and `conclusion === 'success'`.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const {
    resolveVerificationRun, ensureVerificationRun, findBranchForSha, dispatchWorkflow,
    sanitizeVerificationWorkflows, DEFAULT_VERIFICATION_WORKFLOWS, RELEASE_WORKFLOW_FILE,
} = require('../utils/deployment/releaseVerifier');
const { resolveDeploymentConfig } = require('../utils/deployment/config');
const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { signRequest } = require('../utils/deployment/auth');

const SHA = 'a'.repeat(40);
const OTHER_SHA = 'b'.repeat(40);
const REPO = 'ProjectHub-fie/PrimeBot';
const CI = 'primebot-tests.yml';
const RELEASE = 'release-deploy.yml';

/** A tiny stateful GitHub: run lists, branch lookup and dispatch. */
function fakeGithub({
    sha = SHA,
    runs = [],
    branches = ['main'],
    dispatchStatus = 204,
    appearAfter = 0,
    newRun = null,
    completeAfter = 1,
    conclusion = 'success',
    branchStatus = 200,
} = {}) {
    const calls = [];
    let visible = [...runs];
    let dispatched = false;
    let pollsAfterDispatch = 0;
    let pollsSinceVisible = 0;
    let pending = null;
    let appeared = false;

    const api = async (p, token, opts = {}) => {
        const method = opts.method || 'GET';
        calls.push({ method, path: p, body: opts.body || null });

        if (method === 'POST' && /\/dispatches$/.test(p)) {
            if (dispatchStatus >= 300) return { ok: false, status: dispatchStatus, body: null };
            dispatched = true;
            pending = newRun;
            return { ok: true, status: 204, body: null };
        }
        if (/branches-where-head$/.test(p)) {
            if (branchStatus >= 300) return { ok: false, status: branchStatus, body: null };
            return { ok: true, status: 200, body: branches.map(name => ({ name })) };
        }
        if (/\/actions\/runs\/\d+$/.test(p)) {
            const id = Number(p.split('/').pop());
            const found = visible.find(r => Number(r.id) === id);
            return found ? { ok: true, status: 200, body: found } : { ok: false, status: 404, body: null };
        }
        if (/\/actions\/workflows\/.+\/runs\?/.test(p)) {
            if (dispatched && pending && pollsAfterDispatch++ >= appearAfter) {
                // The dispatched run shows up `appearAfter` polls later, queued…
                visible = [{ ...pending, status: 'queued', conclusion: null }, ...visible];
                pending = null;
                appeared = true;
                pollsSinceVisible = 0;
            } else if (dispatched && appeared) {
                // …and finishes `completeAfter` polls after that.
                pollsSinceVisible += 1;
                if (pollsSinceVisible >= completeAfter) {
                    visible = visible.map((r) => (Number(r.id) === Number(newRun.id)
                        ? { ...r, status: 'completed', conclusion }
                        : r));
                }
            }
            return { ok: true, status: 200, body: { workflow_runs: visible } };
        }
        return { ok: false, status: 404, body: null };
    };
    api.calls = calls;
    api.dispatches = () => calls.filter(c => c.method === 'POST');
    return api;
}

function run(overrides = {}) {
    return {
        id: 1001,
        head_sha: SHA,
        status: 'completed',
        conclusion: 'success',
        path: `.github/workflows/${CI}`,
        repository: { full_name: REPO },
        html_url: 'https://github.com/o/r/actions/runs/1001',
        created_at: '2026-12-24T10:00:00Z',
        run_started_at: '2026-12-24T10:00:00Z',
        ...overrides,
    };
}

/** Deterministic clock: `sleep` advances it, so no test ever waits. */
function clock() {
    let t = 0;
    return {
        now: () => t,
        sleep: async (ms) => { t += ms; },
        get elapsed() { return t; },
    };
}

// ── 1. Exactly one candidate, never the release workflow ─────────────────

test('the only CI verification candidate is primebot-tests.yml', () => {
    assert.deepEqual(DEFAULT_VERIFICATION_WORKFLOWS, [CI]);
    assert.equal(RELEASE_WORKFLOW_FILE, RELEASE);
    const cfg = resolveDeploymentConfig({
        DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', DEPLOYMENT_WEBHOOK_SECRET: 'x'.repeat(24),
    });
    assert.deepEqual(cfg.verificationWorkflows, [CI]);
});

test('release-deploy.yml is dropped from any candidate list, however it is named', () => {
    assert.deepEqual(sanitizeVerificationWorkflows([RELEASE]), [CI]);
    assert.deepEqual(sanitizeVerificationWorkflows([RELEASE, CI]), [CI]);
    assert.deepEqual(sanitizeVerificationWorkflows([`.github/workflows/${RELEASE}`]), [CI]);
    assert.deepEqual(sanitizeVerificationWorkflows([CI, CI]), [CI]);
    assert.deepEqual(sanitizeVerificationWorkflows([]), [CI]);
    assert.deepEqual(sanitizeVerificationWorkflows(null), [CI]);
});

test('the environment cannot reintroduce the release workflow', () => {
    const base = { DEPLOYMENT_ENABLED: 'true', NODE_ROLE: 'sn1', DEPLOYMENT_WEBHOOK_SECRET: 'x'.repeat(24) };
    for (const value of [RELEASE, `${RELEASE},${CI}`, `${CI},${RELEASE}`]) {
        const cfg = resolveDeploymentConfig({ ...base, DEPLOYMENT_VERIFICATION_WORKFLOWS: value });
        assert.deepEqual(cfg.verificationWorkflows, [CI], `env "${value}"`);
    }
});

test('the resolver never asks GitHub about release-deploy.yml', async () => {
    const api = fakeGithub();
    await resolveVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api,
        workflowFiles: [RELEASE, CI], waitMs: 0,
    });
    assert.ok(api.calls.length > 0);
    for (const call of api.calls) {
        assert.equal(call.path.includes(RELEASE), false, `asked GitHub about ${RELEASE}`);
    }
    assert.match(api.calls[0].path, /primebot-tests\.yml/);
});

test('the receiver refuses release-deploy.yml as an evidence workflow', async () => {
    let verified = false;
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
        verifyRelease: async () => { verified = true; return { ok: true }; },
    });
    try {
        const { port } = await new Promise((done) => {
            receiver.server.listen(0, '127.0.0.1', () => done(receiver.server.address()));
        });
        const body = JSON.stringify({
            releaseId: 'abc123def456-r30', commitSha: SHA,
            verificationRunId: 9101, verificationWorkflow: RELEASE,
        });
        const res = await fetch(`http://127.0.0.1:${port}/deploy/prepare`, {
            method: 'POST',
            headers: {
                'content-type': 'application/json',
                ...signRequest({ secret: 'control-secret-value-1234', body }).headers,
            },
            body,
        });
        assert.equal(res.status, 400);
        const json = await res.json();
        assert.equal(json.error, 'invalid_verification_workflow');
        assert.deepEqual(json.allowed, [CI]);
        assert.equal(verified, false, 'the release workflow is never even verified');
    } finally {
        await receiver.stop();
    }
});

// ── 2. GitHub API details: pagination, id resolution, identity, SHA ──────

test('run discovery filters by head_sha and asks for one full page', async () => {
    const api = fakeGithub();
    await resolveVerificationRun({ repo: REPO, token: 't', commitSha: SHA, api, waitMs: 0 });
    const url = api.calls[0].path;
    assert.match(url, new RegExp(`head_sha=${SHA}`), 'server-side SHA filter');
    assert.match(url, /per_page=100/, "GitHub's maximum page size");
    // The workflow is addressed by FILE NAME — no numeric id lookup needed.
    assert.match(url, /\/actions\/workflows\/primebot-tests\.yml\/runs/);
});

test('a run belonging to another repository is not evidence', async () => {
    const api = fakeGithub({ runs: [run({ id: 2001, repository: { full_name: 'someone/fork' } })] });
    const res = await resolveVerificationRun({ repo: REPO, token: 't', commitSha: SHA, api, waitMs: 0 });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'workflow_run_wrong_repository');
});

test('a run for a different commit is not evidence', async () => {
    const api = fakeGithub({ runs: [run({ id: 2002, head_sha: OTHER_SHA })] });
    const res = await resolveVerificationRun({ repo: REPO, token: 't', commitSha: SHA, api, waitMs: 0 });
    assert.equal(res.reason, 'no_verification_run_for_sha');
});

// ── 3. Existing evidence is used, never re-dispatched ────────────────────

test('a completed successful run is used without dispatching anything', async () => {
    const api = fakeGithub({ runs: [run({ id: 2003 })] });
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, waitMs: 60_000,
    });
    assert.equal(res.ok, true);
    assert.equal(res.runId, 2003);
    assert.equal(res.dispatched, undefined);
    assert.equal(api.dispatches().length, 0);
});

test('a failed run is reported and never silently re-dispatched', async () => {
    const api = fakeGithub({ runs: [run({ id: 2004, conclusion: 'failure' })] });
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, waitMs: 60_000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'verification_run_not_successful:failure');
    assert.equal(api.dispatches().length, 0, 're-running CI on a broken commit is the operator\'s call');
});

test('without dispatch, a missing run is reported and nothing is created', async () => {
    const api = fakeGithub();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: false, waitMs: 60_000,
    });
    assert.equal(res.reason, 'no_verification_run_for_sha');
    assert.equal(api.dispatches().length, 0);
});

// ── 4. Dispatch: create the evidence run, wait, verify ───────────────────

test('a missing run is dispatched on the branch holding the SHA, then verified', async () => {
    const api = fakeGithub({
        branches: ['feature/x', 'main'],
        newRun: run({ id: 2005, status: 'queued', conclusion: null }),
        appearAfter: 1,
    });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true,
        waitMs: 900_000, pollMs: 10_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, true);
    assert.equal(res.runId, 2005);
    assert.deepEqual(res.dispatched.workflow, CI, 'main is preferred');
    assert.deepEqual(res.dispatched.ref, 'main');

    const posts = api.dispatches();
    assert.equal(posts.length, 1);
    assert.match(posts[0].path, /\/actions\/workflows\/primebot-tests\.yml\/dispatches$/);
    // The evidence run asks for the release-critical suite, not the full one.
    assert.deepEqual(posts[0].body, { ref: 'main', inputs: { suite: 'release-critical' } });
});

test('dispatch falls back to the only branch when main is not the head', async () => {
    const api = fakeGithub({ branches: ['release/1.2'], newRun: run({ id: 2006 }) });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true,
        waitMs: 600_000, pollMs: 5_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, true);
    assert.equal(res.dispatched.ref, 'release/1.2');
});

test('an explicit dispatch ref is used as given', async () => {
    const api = fakeGithub({ newRun: run({ id: 2007 }) });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, dispatchRef: 'release-abc123',
        waitMs: 600_000, pollMs: 5_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.dispatched.ref, 'release-abc123');
    assert.equal(api.calls.some(call => /branches-where-head/.test(call.path)), false);
});

test('a commit that is nobody\'s head cannot be dispatched', async () => {
    const api = fakeGithub({ branches: [] });
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, waitMs: 600_000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'no_branch_for_sha');
    assert.match(res.hint, /branch or tag/);
    assert.equal(api.dispatches().length, 0);
});

test('a branch lookup that fails with 403 is a credential failure', async () => {
    const api = fakeGithub({ branchStatus: 403 });
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, waitMs: 600_000,
    });
    assert.equal(res.reason, 'github_verification_unavailable:403');
    assert.match(res.hint, /403/);
});

test('a dispatch refused with 403 explains the missing actions:write', async () => {
    const api = fakeGithub({ dispatchStatus: 403 });
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, waitMs: 600_000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'dispatch_failed:403');
    assert.match(res.hint, /actions: write/);
});

test('a dispatch to an unknown workflow is reported, not swallowed', async () => {
    const api = fakeGithub({ dispatchStatus: 404 });
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true, waitMs: 600_000,
    });
    assert.equal(res.reason, 'dispatch_failed:404');
    assert.match(res.hint, /primebot-tests\.yml/);
});

test('a dispatched run that never appears is reported', async () => {
    const api = fakeGithub({ newRun: run({ id: 2008 }), appearAfter: 999 });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true,
        waitMs: 60_000, pollMs: 10_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'dispatched_run_not_found');
    assert.deepEqual(res.dispatched, { workflow: CI, ref: 'main' });
    assert.match(res.hint, /moved past this commit|different SHA/);
});

test('a dispatched run that fails CI is a failure, not a pass', async () => {
    const api = fakeGithub({
        newRun: run({ id: 2009 }),
        appearAfter: 0,
        completeAfter: 1,
        conclusion: 'failure',
    });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true,
        waitMs: 600_000, pollMs: 10_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'verification_run_not_successful:failure');
    assert.equal(res.runId, 2009);
});

test('a dispatched run that is still queued is waited for, not reported as in-progress', async () => {
    // Appears immediately, finishes three polls later: a fresh run is `queued`,
    // so reporting `verification_run_in_progress` on first sight would be wrong.
    const api = fakeGithub({
        newRun: run({ id: 2010 }),
        appearAfter: 0,
        completeAfter: 3,
    });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true,
        waitMs: 600_000, pollMs: 10_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, true);
    assert.equal(res.runId, 2010);
    assert.ok(c.elapsed >= 20_000, `waited for the run (${c.elapsed}ms)`);
});

test('a run dispatched for a moved branch (different SHA) is never accepted', async () => {
    // The branch moved between the lookup and the dispatch, so the new run is
    // for another commit: it must not become evidence for this one.
    const api = fakeGithub({
        newRun: run({ id: 2011, head_sha: OTHER_SHA }),
        appearAfter: 0,
    });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: true,
        waitMs: 60_000, pollMs: 10_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'dispatched_run_not_found');
});

// ── 5. The calling run is never a candidate ──────────────────────────────

test('the run doing the registering is excluded from its own evidence', async () => {
    const api = fakeGithub({
        runs: [run({ id: 2012, status: 'in_progress', conclusion: null })],
    });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: false,
        excludeRunIds: [2012], waitMs: 5_000, pollMs: 1_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'no_verification_run_for_sha');
    assert.notEqual(res.runId, 2012);
});

test('without the exclusion the same run would block as in-progress', async () => {
    const api = fakeGithub({
        runs: [run({ id: 2013, status: 'in_progress', conclusion: null })],
    });
    const c = clock();
    const res = await ensureVerificationRun({
        repo: REPO, token: 't', commitSha: SHA, api, dispatch: false,
        waitMs: 5_000, pollMs: 1_000, now: c.now, sleep: c.sleep,
    });
    assert.equal(res.reason, 'verification_run_in_progress');
    assert.equal(res.runId, 2013);
});

// ── 6. Building blocks ───────────────────────────────────────────────────

test('findBranchForSha prefers main and reports every branch', async () => {
    const api = fakeGithub({ branches: ['zeta', 'main', 'alpha'] });
    const res = await findBranchForSha({ repo: REPO, token: 't', commitSha: SHA, api });
    assert.equal(res.ok, true);
    assert.equal(res.branch, 'main');
    assert.deepEqual(res.branches, ['zeta', 'main', 'alpha']);
    assert.match(api.calls[0].path, new RegExp(`/commits/${SHA}/branches-where-head$`));
});

test('a workflow that declares no suite input still gets dispatched (422 fallback)', async () => {
    // GitHub answers 422 "Unexpected inputs provided" when the workflow file at
    // that ref has no such input (an older checkout, or the dashboard mirror).
    // The dispatch must degrade to a bare { ref } instead of failing the release.
    const calls = [];
    const api = async (path, token, opts = {}) => {
        calls.push({ path, body: opts.body, method: opts.method });
        if (calls.length === 1) return { ok: false, status: 422, body: { message: 'Unexpected inputs provided' } };
        return { ok: true, status: 204, body: null };
    };
    const res = await dispatchWorkflow({
        repo: 'o/r', token: 't', workflowFile: 'primebot-tests.yml', ref: 'main', api,
    });
    assert.equal(res.ok, true);
    assert.equal(calls.length, 2, 'one retry');
    assert.deepEqual(calls[0].body, { ref: 'main', inputs: { suite: 'release-critical' } });
    assert.deepEqual(calls[1].body, { ref: 'main' });
});

test('dispatchWorkflow posts the ref and treats 204 as success', async () => {
    const api = fakeGithub();
    const res = await dispatchWorkflow({ repo: REPO, token: 't', workflowFile: CI, ref: 'main', api });
    assert.equal(res.ok, true);
    assert.deepEqual(api.calls[0].body, { ref: 'main', inputs: { suite: 'release-critical' } });
    assert.equal(api.calls[0].method, 'POST');
});

test('a bad commit sha never reaches GitHub', async () => {
    const api = fakeGithub();
    const res = await findBranchForSha({ repo: REPO, token: 't', commitSha: 'nope', api });
    assert.equal(res.reason, 'invalid_commit_sha');
    assert.equal(api.calls.length, 0);
});

// ── 7. The workflow wiring ───────────────────────────────────────────────

const workflowSource = () => fs.readFileSync(
    path.join(__dirname, '..', 'deploy', 'workflows', 'release-deploy.yml'), 'utf8',
);

test('the evidence step resolves, dispatches and waits — with this run excluded', () => {
    const src = workflowSource();
    const step = src.slice(src.indexOf('id: evidence'), src.indexOf('id: evidence') + 1600);
    assert.match(step, /resolve-run/);
    assert.match(step, /--dispatch/);
    assert.match(step, /--exclude-run-id "\$\{\{\s*github\.run_id\s*\}\}"/);
    assert.match(step, /--wait-ms \d+/);
    // The evidence workflow is named nowhere as a candidate.
    assert.equal(step.includes(RELEASE), false);
});

test('dispatching is the only reason actions:write is granted', () => {
    const src = workflowSource();
    const job = src.slice(src.indexOf('  release:'), src.indexOf('    steps:'));
    assert.match(job, /contents: write/);
    assert.match(job, /actions: write/);
    assert.match(job, /dispatching\s+primebot-tests\.yml|dispatch/);
    // The DEPLOY job does not need it: it reads approval history only.
    const deploy = src.slice(src.indexOf('  deploy:'));
    assert.equal(/actions: write/.test(deploy), false);
});

test('manual approval and the serial SN1 → SN2 → SN3 rollout are preserved', () => {
    const src = workflowSource();
    assert.match(src, /environment:\s*\n\s*name: production/);
    assert.match(src, /deploy-rollout\.js/);
    assert.match(src, /DEPLOYMENT_STAGE_ORDER|sn1/);
    assert.match(src, /--expect-ready/);
    // Still dispatch-only.
    const on = src.slice(src.indexOf('\non:'), src.indexOf('\nrun-name:'));
    assert.match(on, /workflow_dispatch:/);
    assert.equal(/^\s{2}(push|pull_request|workflow_run|schedule):/m.test(on), false);
});

test('no workflow file other than the two in the repository is referenced', () => {
    const src = workflowSource();
    const referenced = new Set((src.match(/[A-Za-z0-9_.-]+\.ya?ml/g) || [])
        .filter(name => !name.startsWith('docker')));
    for (const name of referenced) {
        assert.ok(
            [CI, RELEASE].includes(name),
            `release-deploy.yml references ${name}, which is not one of the two workflows`,
        );
    }
});
