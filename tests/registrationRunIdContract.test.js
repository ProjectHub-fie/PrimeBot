// The registration evidence id must survive EVERY layer.
//
// Production evidence (release run 51760183731, verification run 51760233044):
// the workflow resolved the run, printed `verification run: 51760233044
// (primebot-tests.yml, success)`, exported `VERIFICATION_RUN_ID=51760233044`,
// passed `--verification-run-id "$VERIFICATION_RUN_ID"` — and the node still
// answered
//
//     409 release_not_verified — workflow_run_id_missing
//
// The id was not lost. It was RENAMED at one boundary and nobody mirrored the
// old name. Field-by-field, the layers were:
//
//   CLI flag          --verification-run-id
//   CLI property      args['verification-run-id'] → verificationRunId
//   JSON body         verificationRunId                       (canonical)
//   receiver <= r12   payload.workflowRunId                   ← ONLY this
//   receiver >= r13   payload.verificationRunId ?? payload.workflowRunId
//   stored column     bot_deployment_release.workflow_run_id
//
// The node was started 2026-12-24T15:45Z; the release that introduced the
// canonical name (r13) was cut 2026-12-25T02:20Z — so the live receiver was a
// pre-r13 one that never looked at `verificationRunId`. A canonical-only body
// therefore arrives with NO evidence when `workflowRunId` is null, and the
// receiver correctly refuses it.
//
// The fix is a compatibility bridge at that boundary (both names, one value),
// not a suppressed error: the receiver still verifies the run against GitHub.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { execFile } = require('node:child_process');

const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { verifyReleaseRun, verifyRelease } = require('../utils/deployment/releaseVerifier');
const { resolveDeploymentConfig } = require('../utils/deployment/config');
const { signRequest } = require('../utils/deployment/auth');

const ROOT = path.join(__dirname, '..');
const REPO = 'ProjectHub-fie/PrimeBot';
const COMMIT_SHA = 'bb2baee1a002931f2113a8670d84a6888ee8e8c4';
const RELEASE_RUN = 51760183731;
const VERIFICATION_RUN = 51760233044;
const RELEASE_ID = 'bb2baee1a002-r18';
const CI_WORKFLOW = 'primebot-tests.yml';
const CONTROL = 'control-secret-value-1234';

/** A real GitHub API stand-in: one tag, one run, both configurable. */
function githubApi({ run = {}, tag = {} } = {}) {
    const calls = [];
    const record = {
        id: VERIFICATION_RUN,
        head_sha: COMMIT_SHA,
        status: 'completed',
        conclusion: 'success',
        path: `.github/workflows/${CI_WORKFLOW}`,
        repository: { full_name: REPO },
        html_url: `https://github.com/${REPO}/actions/runs/${VERIFICATION_RUN}`,
        created_at: '2026-12-25T09:07:10Z',
        run_started_at: '2026-12-25T09:07:10Z',
        ...run,
    };
    const api = async (p, token, opts = {}) => {
        calls.push(p);
        if ((opts && opts.method) === 'POST') return { ok: true, status: 204, body: null };
        if (/git\/ref\/tags\//.test(p)) {
            return { ok: true, status: 200, body: { object: { sha: COMMIT_SHA, type: 'commit', ...tag } } };
        }
        const id = Number((p.match(/actions\/runs\/(\d+)$/) || [])[1]);
        if (Number.isFinite(id) && id > 0) {
            return Number(id) === Number(record.id)
                ? { ok: true, status: 200, body: record }
                : { ok: false, status: 404, body: null };
        }
        return { ok: true, status: 200, body: { workflow_runs: [record] } };
    };
    api.calls = calls;
    api.record = record;
    return api;
}

/** Receives the CLI's real request body for inspection. */
async function captureServer({ respond } = {}) {
    const seen = [];
    const server = http.createServer((req, res) => {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
            let body = null;
            try { body = JSON.parse(raw); } catch { body = null; }
            seen.push({ path: req.url, method: req.method, headers: req.headers, body });
            const out = req.method === 'POST'
                ? (respond ? respond(body) : { status: 200, body: { ok: true, status: 'READY' } })
                : { status: 200, body: { ok: true, nodeId: 'sn1', role: 'sn1' } };
            res.writeHead(out.status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(out.body));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}`,
        seen,
        stop: () => new Promise((resolve) => server.close(resolve)),
    };
}

function runCli(args, env = {}) {
    return new Promise((resolve) => {
        execFile(
            process.execPath,
            [path.join(ROOT, 'scripts', 'deploy-control.js'), ...args],
            {
                cwd: ROOT,
                timeout: 25_000,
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

function prepareArgs(url, { evidence = true } = {}) {
    const args = [
        'prepare', '--url', url,
        '--release-id', RELEASE_ID,
        '--sha', COMMIT_SHA,
        '--run-id', String(RELEASE_RUN),
        '--prepared-by', 'devprojecthub',
    ];
    if (evidence) {
        args.push('--verification-run-id', String(VERIFICATION_RUN));
        args.push('--verification-workflow', CI_WORKFLOW);
    }
    return args;
}

/** The CLI probes `GET /deploy/identity` before it registers; tests want the POST. */
function prepareRequest(capture) {
    const posts = capture.seen.filter((r) => r.path === '/deploy/prepare');
    assert.equal(posts.length, 1, `expected exactly one registration, saw ${capture.seen.map(r => r.method + ' ' + r.path).join(', ')}`);
    return posts[0];
}

const CLI_ENV = {
    DEPLOYMENT_CONTROL_SECRET: CONTROL,
    DEPLOYMENT_WEBHOOK_SECRET: 'webhook-secret-value-1234',
};

// ── 1. The request body carries the id under BOTH names ──────────────────

test('prepare sends the resolved id as verificationRunId AND the legacy workflowRunId', async () => {
    const capture = await captureServer();
    try {
        const res = await runCli(prepareArgs(capture.url), CLI_ENV);
        assert.equal(res.code, 0, `${res.stdout}\n${res.stderr}`);
        const { body } = prepareRequest(capture);
        assert.equal(body.verificationRunId, VERIFICATION_RUN, 'canonical field (r13+)');
        assert.equal(body.workflowRunId, VERIFICATION_RUN, 'legacy mirror (<= r12)');
        assert.equal(body.verificationWorkflow, CI_WORKFLOW);
        assert.equal(body.runId, RELEASE_RUN, 'provenance stays separate from evidence');
        assert.equal(body.commitSha, COMMIT_SHA);
        assert.equal(body.status, 'READY');
    } finally {
        await capture.stop();
    }
});

// ── 2. A pre-r13 receiver accepts that body (no node redeploy needed) ────

test('a pre-r13 receiver, which reads only workflowRunId, accepts the same body', async () => {
    // This is the r11/r12 schema verbatim: `Number(payload.workflowRunId)`,
    // no knowledge of `verificationRunId`. With the canonical-only body the
    // fleet answered 409 workflow_run_id_missing; with the mirror it registers.
    const capture = await captureServer({
        respond: (body) => {
            const workflowRunId = body.workflowRunId == null ? null : Number(body.workflowRunId);
            if (workflowRunId != null && (!Number.isFinite(workflowRunId) || workflowRunId <= 0)) {
                return { status: 400, body: { ok: false, error: 'invalid_workflow_run_id' } };
            }
            if (workflowRunId == null) {
                return {
                    status: 409,
                    body: { ok: false, error: 'release_not_verified', reason: 'workflow_run_id_missing' },
                };
            }
            return { status: 200, body: { ok: true, status: 'READY', verificationRunId: workflowRunId } };
        },
    });
    try {
        const res = await runCli(prepareArgs(capture.url), CLI_ENV);
        assert.equal(res.code, 0, `a legacy receiver must accept this body:\n${res.stdout}\n${res.stderr}`);
        assert.match(res.stdout, new RegExp(`evidence run ${VERIFICATION_RUN}`));
    } finally {
        await capture.stop();
    }
});

// ── 3. End to end: the real CLI → the real receiver → real verification ──

function configFor() {
    return {
        ...resolveDeploymentConfig({
            DEPLOYMENT_ENABLED: 'true',
            NODE_ROLE: 'sn1',
            DEPLOYMENT_CONTROL_SECRET: CONTROL,
            DEPLOYMENT_WEBHOOK_SECRET: 'webhook-secret-value-1234',
            // the real verifier needs a token; it is never logged or returned
            DEPLOYMENT_GITHUB_TOKEN: 'gh-test-token',
            DEPLOYMENT_GITHUB_REPO: REPO,
        }),
        port: 0,
        bind: '127.0.0.1',
    };
}

test('the real receiver verifies 51760233044 against GitHub and stores it', async () => {
    const api = githubApi();
    const prepared = [];
    const receiver = createDeploymentReceiver({
        config: configFor(),
        coordinator: {
            prepareRelease: async (p) => {
                prepared.push(p);
                return { status: 'READY', testsPassed: p.testsPassed, workflowRunId: p.workflowRunId };
            },
        },
        store: { consumeNonce: async () => true, getRelease: async () => null, audit: async () => {} },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        // The REAL verifier: tag check + run check against the fake GitHub.
        verifyRelease: (opts) => verifyRelease({ ...opts, api }),
    });
    try {
        const { port } = await new Promise((resolve) => {
            receiver.server.listen(0, '127.0.0.1', () => resolve(receiver.server.address()));
        });
        const res = await runCli(prepareArgs(`http://127.0.0.1:${port}`), CLI_ENV);

        assert.equal(res.code, 0, `${res.stdout}\n${res.stderr}`);
        assert.equal(prepared.length, 1, 'the release was registered');
        assert.equal(prepared[0].workflowRunId, VERIFICATION_RUN, 'the stored evidence id is the CI run');
        assert.equal(prepared[0].commitSha, COMMIT_SHA);
        assert.notEqual(prepared[0].workflowRunId, RELEASE_RUN, 'never the release run itself');

        // It really asked GitHub about THAT run, after checking the tag.
        assert.ok(api.calls.some(p => new RegExp(`git/ref/tags/release-${RELEASE_ID}$`).test(p)), api.calls.join(' '));
        assert.ok(api.calls.includes(`/repos/${REPO}/actions/runs/${VERIFICATION_RUN}`), api.calls.join(' '));
        assert.match(res.stdout, new RegExp(`registered ${RELEASE_ID}`));
    } finally {
        await receiver.stop();
    }
});

// ── 4. The receiver still validates the run itself ───────────────────────

test('the verification run must be primebot-tests.yml, this SHA, completed and successful', async () => {
    const base = { repo: REPO, token: 't', workflowRunId: VERIFICATION_RUN, commitSha: COMMIT_SHA };

    const ok = await verifyReleaseRun({ ...base, api: githubApi(), workflowFile: [CI_WORKFLOW] });
    assert.equal(ok.ok, true);
    assert.equal(ok.run.workflow, CI_WORKFLOW);

    const wrongRepo = await verifyReleaseRun({
        ...base, workflowFile: [CI_WORKFLOW],
        api: githubApi({ run: { repository: { full_name: 'someone/else' } } }),
    });
    assert.equal(wrongRepo.ok, false);
    assert.equal(wrongRepo.reason, 'workflow_run_wrong_repository');

    const wrongWorkflow = await verifyReleaseRun({
        ...base, workflowFile: [CI_WORKFLOW],
        api: githubApi({ run: { path: '.github/workflows/release-deploy.yml' } }),
    });
    assert.equal(wrongWorkflow.ok, false);
    assert.match(wrongWorkflow.reason, /workflow_run_not_allowed|workflow/);

    const wrongSha = await verifyReleaseRun({
        ...base, workflowFile: [CI_WORKFLOW],
        api: githubApi({ run: { head_sha: 'deadbeef'.repeat(5) } }),
    });
    assert.equal(wrongSha.ok, false);
    assert.equal(wrongSha.reason, 'workflow_run_sha_mismatch');

    const failed = await verifyReleaseRun({
        ...base, workflowFile: [CI_WORKFLOW],
        api: githubApi({ run: { conclusion: 'failure' } }),
    });
    assert.equal(failed.ok, false);
    assert.equal(failed.reason, 'workflow_run_not_successful:failure');

    const unfinished = await verifyReleaseRun({
        ...base, workflowFile: [CI_WORKFLOW],
        api: githubApi({ run: { status: 'in_progress', conclusion: null } }),
    });
    assert.equal(unfinished.ok, false);
    assert.equal(unfinished.reason, 'workflow_run_not_successful:in_progress');

    const wrongTag = await verifyRelease({
        ...base, releaseId: RELEASE_ID, workflowFile: [CI_WORKFLOW],
        api: githubApi({ tag: { sha: 'deadbeef'.repeat(5) } }),
    });
    assert.equal(wrongTag.ok, false);
    assert.equal(wrongTag.reason, 'release_tag_sha_mismatch');
});

// ── 5. Missing evidence is still refused ─────────────────────────────────

test('with no id at all the receiver still answers workflow_run_id_missing', async () => {
    const capture = await captureServer();
    let body;
    try {
        const res = await runCli(prepareArgs(capture.url, { evidence: false }), CLI_ENV);
        assert.equal(res.code, 0, `${res.stdout}\n${res.stderr}`);
        body = prepareRequest(capture).body;
    } finally {
        await capture.stop();
    }
    // `--run-id` (provenance) must NOT be offered as evidence.
    assert.equal(body.verificationRunId, null);
    assert.equal(body.workflowRunId, null);
    assert.equal(body.runId, RELEASE_RUN);

    const asked = [];
    const receiver = createDeploymentReceiver({
        config: configFor(),
        coordinator: { prepareRelease: async () => ({ status: 'READY', testsPassed: true }) },
        store: { consumeNonce: async () => true, getRelease: async () => null, audit: async () => {} },
        logger: { log() {}, warn() {}, error() {}, info() {}, debug() {} },
        verifyRelease: async (opts) => { asked.push(opts); return { ok: true }; },
    });
    try {
        const { port } = await new Promise((resolve) => {
            receiver.server.listen(0, '127.0.0.1', () => resolve(receiver.server.address()));
        });
        const raw = JSON.stringify(body);
        const response = await fetch(`http://127.0.0.1:${port}/deploy/prepare`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...signRequest({ secret: CONTROL, body: raw }).headers },
            body: raw,
        });
        const payload = await response.json();
        assert.equal(response.status, 409);
        assert.equal(payload.error, 'release_not_verified');
        assert.equal(payload.reason, 'workflow_run_id_missing');
        assert.equal(asked.length, 0, 'GitHub is not consulted without an id');
    } finally {
        await receiver.stop();
    }
});

// ── 6. The shapes cannot silently drift apart again ─────────────────────

test('the CLI never promotes the provenance run id to evidence', () => {
    const cli = fs.readFileSync(path.join(ROOT, 'scripts', 'deploy-control.js'), 'utf8');
    const prepare = cli.slice(cli.indexOf("if (command === 'prepare')"), cli.indexOf("if (command === 'approve')"));
    assert.match(prepare, /const verificationRunId = evidenceArg/);
    // The evidence assignment must not consult --run-id (provenance). Examine
    // only that statement — `registeredByRunId` legitimately reads the flag.
    const evidenceBlock = prepare.slice(prepare.indexOf('const evidenceArg'),
        prepare.indexOf('const registeredByRunId'));
    assert.equal(/args\['run-id'\]/.test(evidenceBlock), false,
        '--run-id must never be the evidence fallback');
    assert.match(prepare, /workflowRunId: verificationRunId/, 'the legacy mirror must exist');
});

test('both receiver generations read a name the payload actually carries', () => {
    const receiver = fs.readFileSync(path.join(ROOT, 'utils', 'deployment', 'receiver.js'), 'utf8');
    // canonical first, legacy alias second
    assert.match(receiver, /payload\.verificationRunId != null/);
    assert.match(receiver, /: payload\.workflowRunId/);
    // and the stored column is fed from the resolved id, not the raw payload
    assert.match(receiver, /workflowRunId: verificationRunId/);
});

// ── 7. The second wall on a pre-r13 node, pinned so it is never a surprise ──

test('a pre-r13 node accepts the mirrored id but still refuses a CI run by workflow', async () => {
    // r11/r12 pass `workflowFile: config.releaseWorkflow` (DEPLOYMENT_RELEASE_WORKFLOW,
    // default `release-deploy.yml`) into the verifier. Mirroring the id clears
    // `workflow_run_id_missing` and exposes the real remaining blocker:
    // `workflow_run_wrong_workflow`. This cannot be fixed from the client — the
    // allowlist lives on the node — which is why the release deadlock needs one
    // node-side action (DEPLOYMENT_RELEASE_WORKFLOW=primebot-tests.yml, or the
    // r13+ receiver). Asserting it here keeps the bootstrap step documented and
    // prevents someone "fixing" it by letting the release run verify itself.
    const legacy = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: VERIFICATION_RUN, commitSha: COMMIT_SHA,
        workflowFile: 'release-deploy.yml',
        api: githubApi(),
    });
    assert.equal(legacy.ok, false);
    assert.equal(legacy.reason, 'workflow_run_wrong_workflow');

    // ...and the same run passes once the node expects the CI workflow.
    const upgraded = await verifyReleaseRun({
        repo: REPO, token: 't', workflowRunId: VERIFICATION_RUN, commitSha: COMMIT_SHA,
        workflowFile: [CI_WORKFLOW],
        api: githubApi(),
    });
    assert.equal(upgraded.ok, true);

    // The log names the operator action instead of leaving a bare reason code.
    const cli = fs.readFileSync(path.join(ROOT, 'scripts', 'deploy-control.js'), 'utf8');
    assert.match(cli, /DEPLOYMENT_RELEASE_WORKFLOW=primebot-tests\.yml/);
    assert.match(cli, /Do NOT "fix" this by letting the release run verify itself/);
    assert.match(cli, /reason === 'workflow_run_id_missing'/);
});
