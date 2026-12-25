// `resolve-run` must stay alive while it waits.
//
// The production failure this pins: for SHA c398625e the RELEASE step ran
// `deploy-control.js resolve-run --dispatch --wait-ms 1800000`, the dispatch
// WORKED (a `primebot-tests.yml` run was created), and the step then exited
// GREEN after two seconds with an empty $GITHUB_OUTPUT — so the next step
// reported "no completed verification run was resolved".
//
// The cause was `setTimeout(...).unref()` in the sleep between polls. An unref'd
// timer does not keep the Node event loop alive, so with no other pending handle
// the process ended with code 0 while the promise was still pending. In-process
// tests could never catch it (node:test keeps the loop alive), so these tests
// run the REAL CLI as a SUBPROCESS against a local fake GitHub API.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const SHA = 'c398625e5b9df7970a0952167ee34681727128bd';
const OTHER_SHA = 'deadbeef'.repeat(5);
const REPO = 'ProjectHub-fie/PrimeBot';
const CI = 'primebot-tests.yml';

/**
 * A local GitHub stand-in. `plan` decides, per poll, what the run list holds, so
 * a test can script "invisible for two polls, then queued, then success".
 */
function fakeGitHub(plan = {}) {
    const {
        runsForPoll = () => [],
        branches = ['main'],
        dispatchStatus = 204,
        branchStatus = 200,
        onDispatch = null,
    } = plan;
    const state = { polls: 0, dispatches: 0, dispatchedIds: [], seen: [] };

    const server = http.createServer((req, res) => {
        const url = req.url || '';
        const send = (status, body) => {
            const payload = body == null ? '' : JSON.stringify(body);
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(payload);
        };
        if (req.method === 'POST' && url.includes('/dispatches')) {
            state.dispatches += 1;
            if (onDispatch) onDispatch(state);
            if (dispatchStatus >= 300) return send(dispatchStatus, { message: 'nope' });
            return send(204, null);
        }
        if (url.includes('/branches-where-head')) {
            if (branchStatus >= 300) return send(branchStatus, { message: 'nope' });
            return send(200, branches.map(name => ({ name })));
        }
        if (url.includes('/actions/workflows/') && url.includes('/runs')) {
            const body = runsForPoll(state.polls, state);
            state.polls += 1;
            state.seen.push(url);
            return send(200, { workflow_runs: body });
        }
        return send(404, { message: 'not found' });
    });

    return {
        state,
        start: () => new Promise((done) => server.listen(0, '127.0.0.1', () => done(server.address().port))),
        stop: () => new Promise((done) => server.close(done)),
    };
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

/** Run the real CLI and resolve with its exit code, stdout and outputs. */
function runCli({ apiUrl, args, env = {} }) {
    const outputFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'resolve-run-')), 'out.txt');
    return new Promise((resolve) => {
        const child = spawn(process.execPath, [
            path.join(ROOT, 'scripts', 'deploy-control.js'),
            'resolve-run',
            '--repo', REPO,
            '--sha', SHA,
            '--token', 'test-token',
            '--output', outputFile,
            ...args,
        ], {
            cwd: ROOT,
            env: {
                ...process.env,
                GITHUB_API_URL: apiUrl,
                GITHUB_RUN_ID: '',
                DEPLOYMENT_ENABLED: '',
                GITHUB_TOKEN: '',
                GH_TOKEN: '',
                ...env,
            },
        });
        let stdout = '';
        let stderr = '';
        const started = Date.now();
        child.stdout.on('data', (chunk) => { stdout += chunk; });
        child.stderr.on('data', (chunk) => { stderr += chunk; });
        child.on('close', (code) => {
            const outputs = fs.existsSync(outputFile) ? fs.readFileSync(outputFile, 'utf8') : '';
            resolve({ code, stdout, stderr, outputs, elapsedMs: Date.now() - started });
        });
    });
}

// ── The production regression ────────────────────────────────────────────

test('the CLI waits for a run that only becomes visible after the dispatch', async () => {
    // Invisible for the first two polls (GitHub really is this slow), then
    // queued, then completed/success.
    const gh = fakeGitHub({
        runsForPoll: (poll) => {
            if (poll < 2) return [];
            if (poll < 4) return [runRecord({ status: 'in_progress', conclusion: null })];
            return [runRecord({ status: 'completed', conclusion: 'success' })];
        },
    });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--dispatch', '--wait-ms', '30000', '--poll-ms', '150'],
        });
        assert.equal(res.code, 0, `exit ${res.code}\n${res.stdout}\n${res.stderr}`);
        assert.match(res.outputs, new RegExp(`verification_run_id=51728216827`));
        assert.match(res.outputs, /verification_workflow=primebot-tests\.yml/);

        // The regression: it must not exit before the run settled.
        assert.equal(gh.state.dispatches, 1, 'exactly one dispatch');
        assert.ok(gh.state.polls >= 4, `polled until settled (polled ${gh.state.polls}x)`);
        assert.ok(res.elapsedMs >= 300, `it actually waited (${res.elapsedMs}ms)`);

        // The log proves run id, SHA, status and conclusion.
        assert.match(res.stdout, /dispatch if missing: yes/);
        assert.match(res.stdout, /dispatched primebot-tests\.yml on main/);
        assert.match(res.stdout, /poll: c398625e5b9d primebot-tests\.yml → \d+ run\(s\)/);
        assert.match(res.stdout, /newest 51728216827 in_progress/);
        assert.match(res.stdout, /51728216827 completed\/success/);
        assert.match(res.stdout, /verification run: 51728216827 \(primebot-tests\.yml, success\)/);
    } finally {
        await gh.stop();
    }
});

test('the process never exits green without outputs when a dispatch was needed', async () => {
    // A run that never appears: the CLI must FAIL (exit != 0), not succeed with
    // an empty output file — that is what produced "no completed verification
    // run was resolved" downstream.
    const gh = fakeGitHub({ runsForPoll: () => [] });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--dispatch', '--wait-ms', '400', '--poll-ms', '100'],
        });
        assert.notEqual(res.code, 0, 'a timed-out wait is a failure');
        assert.equal(res.outputs.trim(), '', 'and it writes no verification outputs');
        assert.match(res.stdout + res.stderr, /dispatched_run_not_found/);
        assert.match(res.stdout + res.stderr, /cannot prove c398625e5b9d passed CI/);
    } finally {
        await gh.stop();
    }
});

// ── Dispatch failures are reported as dispatch failures ──────────────────

test('a dispatch refused with 403 fails loudly and names actions:write', async () => {
    const gh = fakeGitHub({ runsForPoll: () => [], dispatchStatus: 403 });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--dispatch', '--wait-ms', '5000', '--poll-ms', '100'],
        });
        assert.notEqual(res.code, 0);
        assert.match(res.stdout + res.stderr, /dispatch_failed:403/);
        assert.match(res.stdout + res.stderr, /actions: write/);
        assert.match(res.stdout, /dispatch FAILED: primebot-tests\.yml on main/);
    } finally {
        await gh.stop();
    }
});

test('a failed run is rejected with its conclusion, not treated as a pass', async () => {
    const gh = fakeGitHub({
        runsForPoll: (poll) => (poll < 1
            ? []
            : [runRecord({ status: 'completed', conclusion: 'failure' })]),
    });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--dispatch', '--wait-ms', '20000', '--poll-ms', '100'],
        });
        assert.notEqual(res.code, 0);
        assert.match(res.stdout + res.stderr, /verification_run_not_successful:failure/);
        assert.equal(res.outputs.trim(), '');
    } finally {
        await gh.stop();
    }
});

// ── Existing evidence is reused ──────────────────────────────────────────

test('an existing successful exact-SHA run is reused without dispatching', async () => {
    const gh = fakeGitHub({ runsForPoll: () => [runRecord()] });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--dispatch', '--wait-ms', '5000', '--poll-ms', '100'],
        });
        assert.equal(res.code, 0, res.stdout + res.stderr);
        assert.equal(gh.state.dispatches, 0, 'no second run was created');
        assert.match(res.outputs, /verification_run_id=51728216827/);
        assert.equal(/dispatched primebot-tests/.test(res.stdout), false);
    } finally {
        await gh.stop();
    }
});

test('a run for a different SHA is never accepted as evidence', async () => {
    const gh = fakeGitHub({ runsForPoll: () => [runRecord({ head_sha: OTHER_SHA })] });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--dispatch', '--wait-ms', '400', '--poll-ms', '100'],
        });
        assert.notEqual(res.code, 0);
        // It also could not be dispatched away: the only runs are for another SHA.
        assert.match(res.stdout + res.stderr, /no_branch_for_sha|dispatched_run_not_found/);
        assert.equal(res.outputs.trim(), '');
    } finally {
        await gh.stop();
    }
});

test('the registering run is excluded, so it can never wait for itself', async () => {
    const gh = fakeGitHub({
        runsForPoll: () => [runRecord({ status: 'in_progress', conclusion: null })],
    });
    const port = await gh.start();
    try {
        const res = await runCli({
            apiUrl: `http://127.0.0.1:${port}`,
            args: ['--exclude-run-id', '51728216827', '--wait-ms', '400', '--poll-ms', '100'],
        });
        assert.notEqual(res.code, 0);
        assert.match(res.stdout, /excluding this run: 51728216827/);
        assert.match(res.stdout + res.stderr, /no_verification_run_for_sha/);
    } finally {
        await gh.stop();
    }
});

test('a missing token is a failure, not a green step with no outputs', async () => {
    const res = await new Promise((done) => {
        const child = spawn(process.execPath, [
            path.join(ROOT, 'scripts', 'deploy-control.js'), 'resolve-run',
            '--repo', REPO, '--sha', SHA,
        ], {
            cwd: ROOT,
            env: {
                ...process.env, GITHUB_TOKEN: '', GH_TOKEN: '', DEPLOYMENT_GITHUB_TOKEN: '',
                DEPLOYMENT_ENABLED: '', GITHUB_API_URL: 'http://127.0.0.1:1',
            },
        });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (c) => { stdout += c; });
        child.stderr.on('data', (c) => { stderr += c; });
        child.on('close', (code) => done({ code, stdout, stderr }));
    });
    assert.notEqual(res.code, 0, 'the step must be red, not silently empty');
    assert.match(res.stderr, /no GitHub token configured/);
    assert.match(res.stderr, /a missing token is not a missing CI run/);
});
