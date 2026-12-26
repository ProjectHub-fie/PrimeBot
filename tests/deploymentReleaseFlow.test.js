// Release registration + approval: the integration the production rollout needs.
//
// The failure this pins down is `SN1: request rejected (release_not_prepared)`:
// Release Prepare produced a tag and a manifest but never told the deployment
// registry, and Deploy Production never recorded the environment approval, so
// every rollout died at the first node. These tests drive the real receiver, the
// real coordinator and the real HMAC layer over HTTP; only git, the restart hook
// and the two GitHub verifiers are injected.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { DeploymentCoordinator, STATUS, NODE_STATUS } = require('../utils/deployment/coordinator');
const { signRequest } = require('../utils/deployment/auth');

const SECRET = 'd'.repeat(40);
const SHA = 'a'.repeat(40);
const OTHER_SHA = 'b'.repeat(40);
const RELEASE = 'a1b2c3d4e5f6-r7';

/**
 * In-memory stand-in for utils/deployment/store.js. It reproduces the semantics
 * that matter here: READY is sticky on re-registration, and nonces and the lock
 * are shared state, not per-request.
 */
function fakeStore() {
    const releases = new Map();
    const nodes = new Map();
    const nonces = new Set();
    const auditLog = [];
    let state = {
        releaseId: null, commitSha: null, status: STATUS.IDLE, stage: null, approvedBy: null,
        approvedAt: null, startedAt: null, completedAt: null, failure: null,
        rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
    };
    let lock = null;
    return {
        releases, nodes, nonces, auditLog,
        get state() { return state; },
        get lock() { return lock; },
        async registerRelease(rec) {
            const existing = releases.get(rec.releaseId);
            const sticky = existing && existing.status === 'READY';
            const row = {
                preparedAt: (existing && existing.preparedAt) || new Date(),
                workflowUrl: null, manifest: null,
                ...existing, ...rec,
                status: sticky ? 'READY' : rec.status,
                testsPassed: sticky ? existing.testsPassed : rec.testsPassed,
            };
            releases.set(rec.releaseId, row);
            return row;
        },
        async getRelease(id) { return releases.get(id) || null; },
        async latestRelease() { return [...releases.values()].pop() || null; },
        async setReleaseStatus(id, status) {
            const row = releases.get(id);
            if (row) row.status = status;
            return row;
        },
        async getState() { return { ...state }; },
        async updateState(patch) { state = { ...state, ...patch }; return { ...state }; },
        async upsertNode({ releaseId, nodeId, status, stage = null, expectedSha = null, runningSha = null,
            error = null, detail = null, bumpAttempts = false }) {
            const key = `${releaseId}|${nodeId}`;
            const prev = nodes.get(key) || {
                releaseId, nodeId, status: NODE_STATUS.PENDING, stage: null, expectedSha: null,
                runningSha: null, error: null, detail: null, attempts: 0,
            };
            const next = {
                ...prev, status,
                stage: stage == null ? prev.stage : stage,
                expectedSha: expectedSha || prev.expectedSha,
                runningSha: runningSha || prev.runningSha,
                error,
                detail: detail || prev.detail,
                attempts: prev.attempts + (bumpAttempts ? 1 : 0),
            };
            nodes.set(key, next);
            return next;
        },
        async listNodes(releaseId) { return [...nodes.values()].filter(n => n.releaseId === releaseId); },
        async getNode(releaseId, nodeId) { return nodes.get(`${releaseId}|${nodeId}`) || null; },
        async acquireLock({ releaseId, commitSha, owner, stage, ttlMs }) {
            if (lock && lock.expiresAt > Date.now() && !(lock.releaseId === releaseId && lock.owner === owner)) {
                return { ok: false, reason: 'deployment_lock_held', lock };
            }
            lock = { releaseId, commitSha, owner, stage, expiresAt: Date.now() + ttlMs };
            return { ok: true, lock };
        },
        async renewLock() { return true; },
        async releaseLock({ releaseId = null, owner = null } = {}) {
            if (!lock) return;
            if (releaseId && lock.releaseId !== releaseId) return;
            if (owner && lock.owner !== owner) return;
            lock = null;
        },
        async getLock() { return lock; },
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async audit(entry) { auditLog.push(entry); },
        async listAudit() { return auditLog; },
    };
}

async function harness({
    verify = { ok: true }, approval = { ok: true, approver: 'release-manager' }, requireVerifiedApproval = true,
    controlSecret = null,
} = {}) {
    const store = fakeStore();
    const config = {
        enabled: true,
        requested: true,
        problems: [],
        nodeId: 'sn1',
        role: 'sn1',
        secret: SECRET,
        controlSecret: controlSecret || SECRET,
        port: 0,
        bind: '127.0.0.1',
        repoDir: path.join(os.tmpdir(), `primebot-flow-${crypto.randomUUID()}`),
        restartCommand: 'true',
        restartTimeoutMs: 1000,
        healthTimeoutMs: 1000,
        replayWindowMs: 5 * 60 * 1000,
        lockTtlMs: 60_000,
        stageOrder: ['sn1', 'sn2', 'sn3'],
        githubRepo: 'ProjectHub-fie/PrimeBot',
        githubToken: 'token',
        verifyRelease: true,
        requireVerifiedApproval,
        releaseWorkflow: 'release-prepare.yml',
        deployWorkflow: 'deploy-production.yml',
        notifyUserId: null,
        allowDirtyCheckout: true,
    };
    const coordinator = new DeploymentCoordinator({ store, config, logger: { warn() {}, log() {}, error() {} } });
    const verifications = [];
    const approvals = [];
    const receiver = createDeploymentReceiver({
        config,
        coordinator,
        store,
        gitOps: {
            async checkoutRevision(args) { return { commitSha: args.commitSha, previousSha: null }; },
            async writeReleaseMarker() { return 'marker'; },
        },
        verifyRelease: async (args) => { verifications.push(args); return verify; },
        verifyApproval: async (args) => { approvals.push(args); return approval; },
        restart: () => {},
        logger: { log() {}, warn() {}, error() {}, info() {} },
        buildInfo: () => ({ commitSha: SHA, releaseId: RELEASE }),
    });
    await receiver.start();
    const { port } = receiver.server.address();

    const send = async (route, payload, { secret = null, nonce } = {}) => {
        const signingSecret = secret || (route === '/deploy/prepare' ? config.controlSecret : config.secret);
        const body = JSON.stringify(payload);
        const signed = signRequest({ secret: signingSecret, body, nonce });
        const res = await fetch(`http://127.0.0.1:${port}${route}`, {
            method: 'POST',
            headers: { ...signed.headers, 'content-type': 'application/json' },
            body,
        });
        return { status: res.status, body: await res.json() };
    };

    return {
        store, coordinator, config, verifications, approvals, send, port,
        prepare: (payload, opts) => send('/deploy/prepare', { releaseId: RELEASE, commitSha: SHA, workflowRunId: 4242, ...payload }, opts),
        approve: (payload, opts) => send('/deploy/approve', { releaseId: RELEASE, commitSha: SHA, deployRunId: 9001, ...payload }, opts),
        deploy: (payload, opts) => send('/deploy', { releaseId: RELEASE, commitSha: SHA, owner: 'workflow', ...payload }, opts),
        async close() { await receiver.stop(); },
    };
}

// ── A. registration ────────────────────────────────────────────────────────

test('a successful preparation registers the exact release as READY', async () => {
    const h = await harness();
    try {
        const manifest = { releaseId: RELEASE, commitSha: SHA, status: 'READY', tests: { passed: 2178, failed: 0 } };
        const res = await h.prepare({ manifest, preparedBy: 'github-actions' });

        assert.equal(res.status, 200);
        assert.equal(res.body.status, 'READY');

        const release = await h.store.getRelease(RELEASE);
        assert.equal(release.releaseId, RELEASE);
        assert.equal(release.commitSha, SHA, 'the full 40-character SHA is stored');
        assert.equal(release.workflowRunId, 4242);
        assert.equal(release.status, 'READY');
        assert.equal(release.testsPassed, true);
        assert.deepEqual(release.manifest, manifest, 'the manifest travels with the release');
        assert.equal(release.preparedBy, 'github-actions');

        assert.equal(h.verifications.length, 1, 'GitHub is asked to confirm the tag and the run');
        assert.equal(h.verifications[0].releaseId, RELEASE);
        assert.equal(h.verifications[0].workflowRunId, 4242);
    } finally { await h.close(); }
});

test('a failed preparation is registered as FAILED and can never be READY', async () => {
    const h = await harness();
    try {
        const res = await h.prepare({ testsPassed: false, status: 'FAILED' });
        assert.equal(res.status, 200);
        assert.equal(res.body.status, 'FAILED');

        const release = await h.store.getRelease(RELEASE);
        assert.equal(release.status, 'FAILED');
        assert.equal(release.testsPassed, false);
        assert.equal(h.verifications.length, 0, 'a failed run is recorded, not blessed');

        const deploy = await h.deploy({});
        assert.equal(deploy.status, 409);
        assert.equal(deploy.body.error, 'release_not_ready');
    } finally { await h.close(); }
});

test('registration is refused when GitHub does not confirm the run', async () => {
    const h = await harness({ verify: { ok: false, reason: 'workflow_run_not_successful:failure' } });
    try {
        const res = await h.prepare({});
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'release_not_verified');
        assert.equal(res.body.reason, 'workflow_run_not_successful:failure');
        assert.equal(await h.store.getRelease(RELEASE), null, 'nothing is registered as READY');
    } finally { await h.close(); }
});

test('a duplicate preparation is safe and a failed retry does not retract READY', async () => {
    const h = await harness();
    try {
        const first = await h.prepare({ manifest: { tag: 'release-x' } });
        assert.equal(first.body.status, 'READY');

        const again = await h.prepare({ manifest: { tag: 'release-x' } });
        assert.equal(again.status, 200);
        assert.equal(again.body.status, 'READY');
        assert.equal(h.store.releases.size, 1, 'the release id is the key, so a retry updates one row');

        // A later retry that fails must not retract a release that passed.
        const retryFailed = await h.prepare({ testsPassed: false, status: 'FAILED' });
        assert.equal(retryFailed.body.status, 'READY');
        assert.equal((await h.store.getRelease(RELEASE)).status, 'READY');

        await h.approve({});
        const deploy = await h.deploy({});
        assert.equal(deploy.status, 202, 'the release is still deployable after the failed retry');
    } finally { await h.close(); }
});

// ── B. approval ────────────────────────────────────────────────────────────

test('a prepared release without approval cannot start a rollout', async () => {
    const h = await harness();
    try {
        await h.prepare({});
        const deploy = await h.deploy({});
        assert.equal(deploy.status, 409);
        assert.equal(deploy.body.error, 'approval_required');

        await assert.rejects(
            h.coordinator.beginRollout({ releaseId: RELEASE, commitSha: SHA, owner: 'workflow' }),
            (err) => err.reason === 'approval_required',
        );
    } finally { await h.close(); }
});

test('the environment approval records the actor GitHub verified, not the payload', async () => {
    const h = await harness({ approval: { ok: true, approver: 'real-reviewer' } });
    try {
        await h.prepare({});
        const res = await h.approve({ approver: 'claimed-by-caller' });

        assert.equal(res.status, 200);
        assert.equal(res.body.approver, 'real-reviewer');
        assert.equal(h.store.state.approvedBy, 'real-reviewer');
        assert.equal(h.store.state.releaseId, RELEASE);
        assert.ok(h.store.state.approvedAt, 'the approval timestamp is what beginRollout checks');

        const audit = h.store.auditLog.find(entry => entry.event === 'release_approved');
        assert.equal(audit.actor, 'real-reviewer');
        assert.equal(audit.detail.source, 'github_environment');

        const deploy = await h.deploy({});
        assert.equal(deploy.status, 202, 'the approved release can now roll out');
    } finally { await h.close(); }
});

test('rollout re-verifies stored CI evidence, never its in-progress release run id', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({ runId: 9001 })).status, 200);
        assert.equal((await h.approve({})).status, 200);
        const deploy = await h.deploy({ workflowRunId: 9001 });

        assert.equal(deploy.status, 202);
        assert.equal(h.verifications.length, 2);
        assert.equal(h.verifications[0].workflowRunId, 4242, 'registration pins the completed CI evidence');
        assert.equal(h.verifications[1].workflowRunId, 4242, 'rollout rechecks the pinned evidence');
        assert.deepEqual(h.verifications[1].workflowFile, ['primebot-tests.yml']);
        assert.notEqual(h.verifications[1].workflowRunId, 9001, 'release-deploy.yml cannot verify itself');
    } finally { await h.close(); }
});

test('an approval GitHub never recorded is rejected', async () => {
    const h = await harness({ approval: { ok: false, reason: 'deploy_approval_missing' } });
    try {
        await h.prepare({});
        const res = await h.approve({});
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'approval_not_verified');
        assert.equal(res.body.reason, 'deploy_approval_missing');
        assert.equal(h.store.state.approvedAt, null, 'no approval was recorded');

        const deploy = await h.deploy({});
        assert.equal(deploy.status, 409);
        assert.equal(deploy.body.error, 'approval_required');
    } finally { await h.close(); }
});

test('an approval for a different commit is rejected', async () => {
    const h = await harness();
    try {
        await h.prepare({});
        const res = await h.approve({ commitSha: OTHER_SHA });
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'sha_mismatch');
        assert.equal(h.store.state.approvedAt, null);
    } finally { await h.close(); }
});

test('approving an unregistered release fails with release_not_prepared', async () => {
    const h = await harness();
    try {
        const res = await h.approve({});
        assert.equal(res.status, 404);
        assert.equal(res.body.error, 'release_not_prepared');
    } finally { await h.close(); }
});

// ── C. rollout ordering and errors ─────────────────────────────────────────

test('a wrong SHA blocks the deployment even when the release is approved', async () => {
    const h = await harness();
    try {
        await h.prepare({});
        await h.approve({});
        const deploy = await h.deploy({ commitSha: OTHER_SHA });
        assert.equal(deploy.status, 409);
        assert.equal(deploy.body.error, 'sha_mismatch');
        assert.equal(h.store.lock, null, 'a rejected request never takes the lock');
    } finally { await h.close(); }
});

test('the full chain registers, approves, then rolls out in stage order', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).body.status, 'READY');
        assert.equal((await h.approve({})).status, 200);
        const deploy = await h.deploy({});

        assert.equal(deploy.status, 202);
        assert.equal(deploy.body.nodeId, 'sn1');

        const state = await h.store.getState();
        assert.equal(state.status, STATUS.DEPLOYING);
        assert.equal(state.stage, 'sn1');
        const nodes = await h.store.listNodes(RELEASE);
        assert.deepEqual(nodes.map(node => node.nodeId), ['sn1', 'sn2', 'sn3'], 'every stage is seeded');
        assert.ok(nodes.every(node => node.status === NODE_STATUS.PENDING || node.status === NODE_STATUS.DEPLOYING));
        assert.equal(h.store.lock.releaseId, RELEASE);
    } finally { await h.close(); }
});

// ── D. the guarantees that must not regress ────────────────────────────────

test('replay protection still rejects a reused nonce', async () => {
    const h = await harness();
    try {
        const nonce = 'fixednonce1234567890';
        const first = await h.prepare({}, { nonce });
        assert.equal(first.status, 200);
        const replay = await h.prepare({}, { nonce });
        assert.equal(replay.status, 409);
        assert.equal(replay.body.error, 'replayed_request');
    } finally { await h.close(); }
});

test('the persistent lock still blocks a concurrent rollout', async () => {
    const h = await harness();
    try {
        await h.prepare({});
        await h.approve({});
        assert.equal((await h.deploy({})).status, 202);

        await assert.rejects(
            h.coordinator.beginRollout({ releaseId: RELEASE, commitSha: SHA, owner: 'someone-else' }),
            (err) => err.reason === 'deployment_lock_held',
        );
    } finally { await h.close(); }
});

test('the registration secret cannot be used to request a deployment', async () => {
    const CONTROL = 'c'.repeat(40);
    const h = await harness({ controlSecret: CONTROL });
    try {
        assert.equal((await h.prepare({})).status, 200, 'prepare signs with the control secret');

        // The control secret is not accepted where a deployment is requested.
        const withControl = await h.send('/deploy', { releaseId: RELEASE, commitSha: SHA, owner: 'prepare' }, { secret: CONTROL });
        assert.equal(withControl.status, 401);
        assert.equal(withControl.body.error, 'bad_signature');

        // And the deploy secret is not accepted for registration.
        const withDeploy = await h.send('/deploy/prepare', { releaseId: 'other-release', commitSha: SHA }, { secret: SECRET });
        assert.equal(withDeploy.status, 401);
        assert.equal(withDeploy.body.error, 'bad_signature');
        assert.equal(await h.store.getRelease('other-release'), null);
    } finally { await h.close(); }
});

test('registration and approval both require a valid signature', async () => {
    const h = await harness();
    try {
        const prepare = await h.prepare({}, { secret: 'x'.repeat(40) });
        assert.equal(prepare.status, 401);
        assert.equal(prepare.body.error, 'bad_signature');
        assert.equal(await h.store.getRelease(RELEASE), null);

        const approve = await h.approve({}, { secret: 'x'.repeat(40) });
        assert.equal(approve.status, 401);
        assert.equal(h.store.state.approvedAt, null);
    } finally { await h.close(); }
});

// ── E. the workflow client ─────────────────────────────────────────────────

const run = promisify(execFile);
const CONTROL = path.join(__dirname, '..', 'scripts', 'deploy-control.js');

function cli(h, args, env = {}) {
    return run(process.execPath, [CONTROL, ...args], {
        env: {
            PATH: process.env.PATH,
            DEPLOY_CONTROL_URL: `http://127.0.0.1:${h.port}`,
            DEPLOYMENT_CONTROL_SECRET: SECRET,
            DEPLOYMENT_WEBHOOK_SECRET: SECRET,
            ...env,
        },
    }).then(out => ({ code: 0, ...out }), err => ({ code: err.code, stdout: err.stdout, stderr: err.stderr }));
}

test('the CLI registers a release and the receiver accepts the signature', async () => {
    const h = await harness();
    try {
        const manifestPath = path.join(h.config.repoDir, 'manifest.json');
        require('node:fs').mkdirSync(h.config.repoDir, { recursive: true });
        require('node:fs').writeFileSync(manifestPath, JSON.stringify({ releaseId: RELEASE, tests: { failed: 0 } }));

        const out = await cli(h, [
            'prepare', '--release-id', RELEASE, '--sha', SHA,
            // the evidence run (CI) and the registering run are different by
            // construction — a run cannot verify itself
            '--run-id', '4242', '--verification-run-id', '5150',
            '--manifest', manifestPath, '--prepared-by', 'github-actions',
        ]);
        assert.equal(out.code, 0, out.stderr);
        assert.match(out.stdout, /registered .* as READY/);

        const release = await h.store.getRelease(RELEASE);
        assert.equal(release.status, 'READY');
        assert.equal(release.workflowRunId, 5150, 'the stored run id is the verified evidence');
        assert.equal(release.preparedBy, 'github-actions');
    } finally { await h.close(); }
});

test('the CLI exits non-zero when the receiver rejects the call', async () => {
    const h = await harness({ verify: { ok: false, reason: 'workflow_run_not_successful:failure' } });
    try {
        const out = await cli(h, ['prepare', '--release-id', RELEASE, '--sha', SHA,
            '--run-id', '4242', '--verification-run-id', '5150']);
        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /registration rejected/);
        assert.equal(await h.store.getRelease(RELEASE), null);
    } finally { await h.close(); }
});

test('the CLI never prints the secret', async () => {
    const h = await harness();
    try {
        const out = await cli(h, ['approve', '--release-id', RELEASE, '--sha', SHA, '--deploy-run-id', '9001']);
        assert.match(out.stderr, /approval rejected/);
        assert.equal(out.stderr.includes(SECRET), false, 'the secret must not reach the log');
    } finally { await h.close(); }
});

test('the CLI skips registration when no control URL is configured', async () => {
    // Release Prepare has no `production` environment, so the node URL secrets
    // resolve to ''. Preparation must still finish.
    const out = await run(process.execPath, [CONTROL, 'prepare', '--optional',
        '--release-id', RELEASE, '--sha', SHA], {
        env: { PATH: process.env.PATH },
    }).then(r => ({ code: 0, ...r }), err => ({ code: err.code, stdout: err.stdout, stderr: err.stderr }));

    assert.equal(out.code, 0, 'a missing control URL must not fail the release');
    assert.match(out.stderr, /DEPLOY_CONTROL_URL is not set/);
    assert.match(out.stderr, /release not registered; it cannot be deployed until it is/);
});

test('the CLI still refuses to register without a URL unless asked to be optional', async () => {
    const out = await run(process.execPath, [CONTROL, 'prepare',
        '--release-id', RELEASE, '--sha', SHA], {
        env: { PATH: process.env.PATH, DEPLOYMENT_CONTROL_SECRET: SECRET },
    }).then(r => ({ code: 0, ...r }), err => ({ code: err.code, stdout: err.stdout, stderr: err.stderr }));

    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /DEPLOY_CONTROL_URL is missing/);
});

test('the approval path is never optional', async () => {
    const out = await run(process.execPath, [CONTROL, 'approve',
        '--release-id', RELEASE, '--sha', SHA, '--deploy-run-id', '9001'], {
        env: { PATH: process.env.PATH, DEPLOYMENT_WEBHOOK_SECRET: SECRET },
    }).then(r => ({ code: 0, ...r }), err => ({ code: err.code, stdout: err.stdout, stderr: err.stderr }));

    assert.notEqual(out.code, 0);
    assert.match(out.stderr, /DEPLOY_CONTROL_URL\) is required/);
});

test('a release registered by the deployment workflow becomes deployable', async () => {
    const h = await harness();
    try {
        // Nothing was registered during preparation.
        assert.equal(await h.store.getRelease(RELEASE), null);
        await assert.rejects(
            h.coordinator.beginRollout({ releaseId: RELEASE, commitSha: SHA, owner: 'workflow' }),
            (err) => err.reason === 'release_not_prepared',
        );

        // Deploy Production registers (idempotently) before asking for approval.
        assert.equal((await h.prepare({})).body.status, 'READY');
        assert.equal((await h.approve({})).status, 200);
        assert.equal((await h.deploy({})).status, 202);
    } finally { await h.close(); }
});

// ── F. a host that predates the control endpoints ──────────────────────────

const http = require('node:http');

/** A receiver that only knows the routes the pre-#179 build had. */
async function staleHost() {
    const server = http.createServer((req, res) => {
        const send = (status, body) => {
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(body));
        };
        if (req.url === '/health') return send(200, { ok: true, commitSha: 'f'.repeat(40) });
        return send(404, { ok: false, error: 'not_found' });
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    return { server, url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(r => server.close(r)) };
}

test('registration on a host without the endpoint names the real cause', async () => {
    const stale = await staleHost();
    try {
        const out = await run(process.execPath, [CONTROL, 'prepare',
            '--url', stale.url, '--release-id', RELEASE, '--sha', SHA, '--run-id', '4242'], {
            env: { PATH: process.env.PATH, DEPLOYMENT_CONTROL_SECRET: SECRET },
        }).then(r => ({ code: 0, ...r }), err => ({ code: err.code, stdout: err.stdout, stderr: err.stderr }));

        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /not_found/);
        assert.match(out.stderr, /running a build older than this workflow/);
        assert.match(out.stderr, /git pull to main \+ restart/);
    } finally { await stale.close(); }
});

test('the probe reports a host that predates the control endpoints', async () => {
    const stale = await staleHost();
    try {
        const out = await run(process.execPath, [CONTROL, 'probe', '--url', stale.url], {
            env: { PATH: process.env.PATH },
        }).then(r => ({ code: 0, ...r }), err => ({ code: err.code, stdout: err.stdout, stderr: err.stderr }));

        assert.notEqual(out.code, 0);
        assert.match(out.stderr, /no control API/);
        assert.match(out.stderr, /must be updated/);
    } finally { await stale.close(); }
});

test('the probe passes against a receiver that has the control API', async () => {
    const h = await harness();
    try {
        const out = await run(process.execPath, [CONTROL, 'probe', '--url', `http://127.0.0.1:${h.port}`], {
            env: { PATH: process.env.PATH },
        });
        assert.match(out.stdout, /control API present/);
    } finally { await h.close(); }
});

test('the probe writes nothing', async () => {
    const h = await harness();
    try {
        await run(process.execPath, [CONTROL, 'probe', '--url', `http://127.0.0.1:${h.port}`], {
            env: { PATH: process.env.PATH },
        });
        assert.equal(await h.store.getRelease(RELEASE), null, 'an unsigned probe must not register anything');
        assert.equal((await h.store.getState()).status, 'IDLE');
    } finally { await h.close(); }
});
