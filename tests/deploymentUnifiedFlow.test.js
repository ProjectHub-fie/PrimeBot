// The unified Release & Deploy pipeline, driven end to end.
//
// Section 1 (RELEASE) and Section 2 (DEPLOYMENT) are one workflow, but the
// guarantees are enforced in three places: the workflow YAML (what may run
// when), the fleet registry (what is deployable) and the rollout driver (what
// gets touched). These tests drive the real receiver, coordinator, HMAC layer
// and rollout driver; only git, the restart hook and the GitHub verifiers are
// injected.
//
// Scenarios covered, in the order the operator meets them:
//   1. successful release preparation
//   2. failed tests prevent a deployment request
//   3. GitHub tag verification failure
//   4. missing or invalid GitHub token
//   5. automatic release → deployment handoff
//   6. missing approval
//   7. valid approval
//   8. incorrect release id or SHA
//   9. duplicate requests and replay protection
//  10. SN1 → SN2 → SN3 sequential deployment
//  11. a node failure stops the rollout
//  12. recovery from an interrupted deployment

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { DeploymentCoordinator, STATUS, NODE_STATUS } = require('../utils/deployment/coordinator');
const { signRequest } = require('../utils/deployment/auth');
const { buildManifest, buildReleaseId } = require('../scripts/release-manifest');
const { runRollout } = require('../scripts/deploy-rollout');

const execFileAsync = promisify(execFile);

const SECRET = 'd'.repeat(40);
const SHA = 'a'.repeat(40);
const OTHER_SHA = 'b'.repeat(40);
const RELEASE = 'a1b2c3d4e5f6-r7';

/**
 * In-memory stand-in for utils/deployment/store.js, with the semantics that
 * matter here: READY is sticky, nonces and the lock are shared state, and the
 * lock is scoped to (release, owner) so a retry can resume.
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
        repoDir: path.join(os.tmpdir(), `primebot-unified-${crypto.randomUUID()}`),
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
        releaseWorkflow: 'release-deploy.yml',
        deployWorkflow: 'release-deploy.yml',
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

    /** Signed GET, the shape Section 1 uses to confirm READY. */
    const view = async (releaseId = RELEASE) => {
        const signed = signRequest({ secret: config.controlSecret, body: '' });
        const res = await fetch(`http://127.0.0.1:${port}/deploy/release?releaseId=${releaseId}`, {
            method: 'GET',
            headers: { ...signed.headers, accept: 'application/json' },
        });
        return { status: res.status, body: await res.json() };
    };

    return {
        store, coordinator, config, verifications, approvals, send, view, port,
        prepare: (payload, opts) => send('/deploy/prepare', { releaseId: RELEASE, commitSha: SHA, workflowRunId: 4242, ...payload }, opts),
        approve: (payload, opts) => send('/deploy/approve', { releaseId: RELEASE, commitSha: SHA, deployRunId: 9001, ...payload }, opts),
        deploy: (payload, opts) => send('/deploy', { releaseId: RELEASE, commitSha: SHA, owner: 'workflow', ...payload }, opts),
        async close() { await receiver.stop(); },
    };
}

// ── 1. Successful release preparation ──────────────────────────────────────

test('1. a successful preparation is READY, verified and visible to Section 1', async () => {
    const h = await harness();
    try {
        const prepared = await h.prepare({});
        assert.equal(prepared.status, 200);
        assert.equal(prepared.body.status, 'READY');
        assert.equal(prepared.body.commitSha, SHA);

        // Section 1 confirms READY from the registry, not from its own tag.
        const read = await h.view();
        assert.equal(read.status, 200);
        assert.equal(read.body.status, 'READY');
        assert.equal(read.body.commitSha, SHA);
        assert.equal(read.body.testsPassed, true);
        assert.equal(read.body.rollout.status, STATUS.AWAITING_APPROVAL);
        assert.equal(read.body.lock, null, 'preparing a release takes no lock');

        // The receiver verified the release through GitHub before accepting it.
        // It verifies an EVIDENCE run of an allowlisted workflow — never this
        // run, which is still in progress and cannot verify itself.
        assert.equal(h.verifications.length, 1);
        // CI evidence comes from the ONE CI workflow, never from the release
        // workflow that is registering the release.
        assert.deepEqual(h.verifications[0].workflowFile, ['primebot-tests.yml']);
        // The evidence run must be a real run id, never this run's absence.
        assert.ok(Number(h.verifications[0].workflowRunId) > 0);
        assert.equal(h.verifications[0].releaseId, RELEASE);
    } finally {
        await h.close();
    }
});

test('1b. the manifest Section 1 writes carries the release id, tag and SHA', () => {
    const manifest = buildManifest({
        commitSha: SHA, runId: 4242, runNumber: 7, testsPassed: 2313, testsFailed: 0, skipped: 1,
    });
    assert.equal(manifest.releaseId, buildReleaseId({ commitSha: SHA, runNumber: 7 }));
    assert.equal(manifest.tag, `release-${manifest.releaseId}`);
    assert.equal(manifest.commitSha, SHA);
    assert.equal(manifest.status, 'READY');
    assert.equal(manifest.workflow, 'release-deploy.yml');
    assert.equal(manifest.deployment.stopOnFailure, true);
});

// ── 2. Failed tests prevent a deployment request ───────────────────────────

test('2. a failed test run can never be approved or deployed', async () => {
    const h = await harness();
    try {
        const prepared = await h.prepare({ testsPassed: false, status: 'FAILED' });
        assert.equal(prepared.status, 200);
        assert.equal(prepared.body.status, 'FAILED');

        const approved = await h.approve({});
        assert.equal(approved.status, 409);
        assert.equal(approved.body.error, 'release_not_ready');

        const deployed = await h.deploy({});
        assert.equal(deployed.status, 409);
        assert.equal(deployed.body.error, 'release_not_ready');

        // And Section 1 would not even get this far: its manifest gate rejects
        // a non-READY manifest before the tag is pushed.
        const failedManifest = buildManifest({ commitSha: SHA, runNumber: 7, testsPassed: 10, testsFailed: 2, status: 'FAILED' });
        assert.equal(failedManifest.status, 'FAILED');
        assert.equal(failedManifest.tests.ok, false);
    } finally {
        await h.close();
    }
});

// ── 3. GitHub tag verification failure ─────────────────────────────────────

test('3. a tag that does not match the commit blocks registration', async () => {
    const h = await harness({ verify: { ok: false, reason: 'release_tag_sha_mismatch' } });
    try {
        const prepared = await h.prepare({});
        assert.equal(prepared.status, 409);
        assert.equal(prepared.body.error, 'release_not_verified');
        assert.equal(prepared.body.reason, 'release_tag_sha_mismatch');
        assert.equal(h.store.releases.size, 0, 'nothing was registered');
        assert.equal((await h.deploy({})).status, 404, 'and nothing can be deployed');
    } finally {
        await h.close();
    }
});

test('3b. a tag alone is not verification: the run must have passed', async () => {
    const h = await harness({ verify: { ok: false, reason: 'workflow_run_not_successful:failure' } });
    try {
        const prepared = await h.prepare({});
        assert.equal(prepared.status, 409);
        assert.equal(prepared.body.reason, 'workflow_run_not_successful:failure');
    } finally {
        await h.close();
    }
});

// ── 4. Missing or invalid GitHub token ─────────────────────────────────────

test('4. without a GitHub token nothing is registered, approved or deployed', async () => {
    const h = await harness({ verify: { ok: false, reason: 'github_token_unconfigured' } });
    try {
        const prepared = await h.prepare({});
        assert.equal(prepared.status, 409);
        assert.equal(prepared.body.reason, 'github_token_unconfigured');

        const approval = await h.approve({});
        assert.equal(approval.status, 404, 'the release was never registered');
    } finally {
        await h.close();
    }
});

test('4b. an invalid token is reported as 401, not as a missing release', async () => {
    const h = await harness({ verify: { ok: false, reason: 'release_tag_unavailable:401' } });
    try {
        const prepared = await h.prepare({});
        assert.equal(prepared.status, 409);
        assert.equal(prepared.body.reason, 'release_tag_unavailable:401');
    } finally {
        await h.close();
    }
    const { githubStatusHint } = require('../utils/deployment/releaseVerifier');
    assert.match(githubStatusHint(401), /invalid, expired or revoked/);
});

test('4c. the verification CLI refuses to run without a usable token', async () => {
    const env = { ...process.env, GITHUB_REPOSITORY: 'ProjectHub-fie/PrimeBot' };
    for (const name of ['DEPLOYMENT_VERIFICATION_TOKEN', 'GITHUB_TOKEN', 'GH_TOKEN']) env[name] = '   ';
    const result = await execFileAsync('node', [
        'scripts/release-verify.js', '--release-id', RELEASE, '--sha', SHA, '--run-id', '4242',
    ], { env, cwd: path.join(__dirname, '..') }).catch(err => err);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /no GitHub token/);
    assert.match(result.stderr, /blank values do not count/);
});

// ── 5. Automatic release → deployment handoff ──────────────────────────────

test('5. Section 2 consumes Section 1 outputs without any manual input', async () => {
    const workflow = fs.readFileSync(
        path.join(__dirname, '..', '.github', 'workflows', 'release-deploy.yml'), 'utf8');
    const deployAt = workflow.search(/^ {2}deploy:/m);
    const deploy = workflow.slice(deployAt);

    assert.match(deploy, /needs: release/);
    for (const field of ['release_id', 'tag', 'commit_sha', 'workflow_run_id']) {
        assert.match(deploy, new RegExp(`needs\\.release\\.outputs\\.${field}`),
            `DEPLOYMENT must take ${field} from the RELEASE job`);
    }
    assert.equal(/inputs\.(release_id|commit_sha|prepare_run_id)/.test(workflow), false);

    // Those exact values are what the registry accepts.
    const h = await harness();
    try {
        const manifest = buildManifest({ commitSha: SHA, runId: 4242, runNumber: 7, testsPassed: 2313 });
        const prepared = await h.prepare({
            releaseId: manifest.releaseId,
            commitSha: manifest.commitSha,
            workflowRunId: manifest.workflowRunId,
        });
        assert.equal(prepared.status, 200);
        assert.equal(prepared.body.releaseId, manifest.releaseId);

        const approved = await h.approve({ releaseId: manifest.releaseId, commitSha: manifest.commitSha });
        assert.equal(approved.status, 200, 'the handoff values approve cleanly');
    } finally {
        await h.close();
    }
});

// ── 6. Missing approval ────────────────────────────────────────────────────

test('6. a prepared release cannot roll out without the environment approval', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        const deployed = await h.deploy({});
        assert.equal(deployed.status, 409);
        assert.equal(deployed.body.error, 'approval_required');
        assert.equal(h.store.lock, null, 'no lock is taken without an approval');
    } finally {
        await h.close();
    }
});

// ── 7. Valid approval ──────────────────────────────────────────────────────

test('7. the recorded approver is the account GitHub verified', async () => {
    const h = await harness({ approval: { ok: true, approver: 'release-manager' } });
    try {
        assert.equal((await h.prepare({})).status, 200);
        const approved = await h.approve({ approver: 'i-am-root' });
        assert.equal(approved.status, 200);
        assert.equal(approved.body.approver, 'release-manager', 'the payload cannot name the approver');
        assert.equal(h.store.state.approvedBy, 'release-manager');
        assert.equal(h.approvals.length, 1);
        assert.equal(h.approvals[0].deployRunId, 9001);
        assert.equal(h.approvals[0].workflowFile, 'release-deploy.yml');

        const deployed = await h.deploy({});
        assert.equal(deployed.status, 202);
        assert.equal(deployed.body.accepted, true);
    } finally {
        await h.close();
    }
});

test('7b. an approval GitHub never recorded is refused', async () => {
    const h = await harness({ approval: { ok: false, reason: 'deploy_approval_missing' } });
    try {
        assert.equal((await h.prepare({})).status, 200);
        const approved = await h.approve({});
        assert.equal(approved.status, 409);
        assert.equal(approved.body.error, 'approval_not_verified');
        assert.equal((await h.deploy({})).status, 409);
    } finally {
        await h.close();
    }
});

// ── 8. Incorrect release id or SHA ─────────────────────────────────────────

test('8. a wrong SHA or an unknown release is rejected at every step', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);

        const wrongSha = await h.deploy({ commitSha: OTHER_SHA });
        assert.equal(wrongSha.status, 409);
        assert.equal(wrongSha.body.error, 'sha_mismatch');

        const unknown = await h.approve({ releaseId: 'ffffffffffff-r99' });
        assert.equal(unknown.status, 404);
        assert.equal(unknown.body.error, 'release_not_prepared');

        const approveWrongSha = await h.approve({ commitSha: OTHER_SHA });
        assert.equal(approveWrongSha.status, 409);
        assert.equal(approveWrongSha.body.error, 'sha_mismatch');

        const unknownDeploy = await h.deploy({ releaseId: 'ffffffffffff-r99' });
        assert.equal(unknownDeploy.status, 404);
        assert.equal(unknownDeploy.body.error, 'release_not_prepared');
    } finally {
        await h.close();
    }
});

// ── 9. Duplicate requests and replay protection ────────────────────────────

test('9. a replayed request is rejected even with a valid signature', async () => {
    const h = await harness();
    try {
        const nonce = 'a'.repeat(32);
        assert.equal((await h.prepare({}, { nonce })).status, 200);
        const replay = await h.prepare({}, { nonce });
        assert.equal(replay.status, 409);
        assert.equal(replay.body.error, 'replayed_request');
        assert.equal(h.store.releases.size, 1, 'the replay did not create a second record');
    } finally {
        await h.close();
    }
});

test('9b. registering the same release twice is idempotent, and a failed retry cannot retract READY', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        assert.equal((await h.prepare({})).status, 200);
        assert.equal(h.store.releases.size, 1);
        assert.equal(h.store.releases.get(RELEASE).status, 'READY');

        const retried = await h.prepare({ testsPassed: false, status: 'FAILED' });
        assert.equal(retried.status, 200);
        assert.equal(h.store.releases.get(RELEASE).status, 'READY', 'READY stays sticky');
    } finally {
        await h.close();
    }
});

test('9c. a second rollout cannot interleave with the one holding the lock', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        assert.equal((await h.approve({})).status, 200);
        assert.equal((await h.deploy({})).status, 202);
        assert.ok(h.store.lock, 'the first rollout holds the persistent lock');

        // A different owner is a different rollout: refused.
        // A different owner is a different rollout: the persistent lock refuses it.
        const competing = await h.deploy({ owner: 'someone-else' });
        assert.equal(competing.status, 409);
        assert.equal(competing.body.error, 'deployment_lock_held');
    } finally {
        await h.close();
    }
});

// ── 10. SN1 → SN2 → SN3 sequential deployment ──────────────────────────────

function transport({ failOn = [], alreadyDeployed = [], sha = SHA } = {}) {
    const seen = [];
    const polls = new Map();
    const fetchImpl = async (url) => {
        const node = new URL(url).hostname.split('.')[0];
        const kind = url.endsWith('/deploy') ? 'deploy' : 'status';
        seen.push(`${node}:${kind}`);
        if (kind === 'deploy') {
            if (failOn.includes(node)) {
                return { ok: false, status: 409, json: async () => ({ ok: false, error: 'checkout_failed' }) };
            }
            return { ok: true, status: 202, json: async () => ({ ok: true, accepted: true }) };
        }
        // A node that is already on the release answers DEPLOYED immediately;
        // a fresh one restarts first, exactly like the real receiver.
        if (alreadyDeployed.includes(node)) {
            return { ok: true, status: 200, json: async () => ({ ok: true, status: 'DEPLOYED', runningSha: sha }) };
        }
        const count = (polls.get(node) || 0) + 1;
        polls.set(node, count);
        return {
            ok: true,
            status: 200,
            json: async () => (count < 2
                ? { ok: true, status: 'RESTARTING' }
                : { ok: true, status: 'DEPLOYED', runningSha: sha }),
        };
    };
    return { seen, fetch: fetchImpl };
}

const NODES = ['sn1', 'sn2', 'sn3'].map(nodeId => ({
    nodeId, url: `http://${nodeId}.test`, envKey: `NODE_${nodeId.toUpperCase()}_DEPLOY_URL`,
}));

test('10. nodes are deployed one at a time, in stage order, each verified by its SHA', async () => {
    const t = transport();
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: RELEASE, commitSha: SHA,
        request: t.fetch, sleep: async () => {}, log: () => {},
    });
    assert.equal(result.ok, true);
    assert.deepEqual(result.results.map(r => `${r.nodeId}:${r.status}`), [
        'sn1:DEPLOYED', 'sn2:DEPLOYED', 'sn3:DEPLOYED',
    ]);
    // Every node is asked to deploy, then polled for its running SHA, before
    // the next node is touched.
    assert.deepEqual(t.seen, [
        'sn1:deploy', 'sn1:status', 'sn1:status',
        'sn2:deploy', 'sn2:status', 'sn2:status',
        'sn3:deploy', 'sn3:status', 'sn3:status',
    ]);
});

// ── 11. A node failure stops the rollout ───────────────────────────────────

test('11. a failing node stops the rollout and later nodes are never touched', async () => {
    const t = transport({ failOn: ['sn2'] });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: RELEASE, commitSha: SHA,
        request: t.fetch, sleep: async () => {}, log: () => {},
    });
    assert.equal(result.ok, false);
    assert.equal(result.failedAt, 'sn2');
    assert.deepEqual(result.results.map(r => `${r.nodeId}:${r.status}`), ['sn1:DEPLOYED', 'sn2:REJECTED']);
    assert.equal(t.seen.some(entry => entry.startsWith('sn3:')), false, 'SN3 was never contacted');
});

test('11b. a node that reports the wrong SHA is a failure, not a success', async () => {
    const result = await runRollout({
        nodes: [NODES[0]], secret: SECRET, releaseId: RELEASE, commitSha: SHA,
        request: async (url) => (url.endsWith('/deploy')
            ? { ok: true, status: 202, json: async () => ({ ok: true, accepted: true }) }
            : { ok: true, status: 200, json: async () => ({ ok: true, status: 'DEPLOYED', runningSha: OTHER_SHA }) }),
        sleep: async () => {}, log: () => {},
    });
    assert.equal(result.ok, false);
    assert.equal(result.results[0].status, 'FAILED');
});

// ── 12. Recovery from an interrupted deployment ────────────────────────────

test('12. a retried rollout skips nodes already on the release', async () => {
    const t = transport({ alreadyDeployed: ['sn1'] });
    const result = await runRollout({
        nodes: NODES, secret: SECRET, releaseId: RELEASE, commitSha: SHA,
        request: t.fetch, sleep: async () => {}, log: () => {}, skipDeployed: true,
    });
    assert.equal(result.ok, true);
    assert.deepEqual(result.results.map(r => `${r.nodeId}:${r.status}`), [
        'sn1:ALREADY_DEPLOYED', 'sn2:DEPLOYED', 'sn3:DEPLOYED',
    ]);
    assert.equal(t.seen.includes('sn1:deploy'), false, 'SN1 is not restarted again');
});

test('12b. the fleet lets the same owner resume after a failure', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        assert.equal((await h.approve({})).status, 200);
        assert.equal((await h.deploy({})).status, 202);

        // SN1 failed mid-rollout: the coordinator records it and frees the lock.
        await h.coordinator.nodeResult({
            releaseId: RELEASE, nodeId: 'sn1', status: NODE_STATUS.FAILED, error: 'checkout_failed',
        });
        assert.equal(h.store.state.status, STATUS.FAILED);
        assert.equal(h.store.lock, null, 'a stopped rollout releases the lock');

        // A retry re-approves (idempotent) and resumes on the same release.
        const reapproved = await h.approve({});
        assert.equal(reapproved.status, 200);
        const resumed = await h.deploy({});
        assert.equal(resumed.status, 202);
        assert.ok(h.store.lock, 'the retry takes the lock again');
    } finally {
        await h.close();
    }
});

test('12c. a completed rollout releases the lock', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        assert.equal((await h.approve({})).status, 200);
        assert.equal((await h.deploy({})).status, 202);
        for (const nodeId of ['sn1', 'sn2', 'sn3']) {
            await h.coordinator.nodeStarted({ releaseId: RELEASE, nodeId });
            await h.coordinator.nodeResult({
                releaseId: RELEASE, nodeId, status: NODE_STATUS.DEPLOYED, reportedSha: SHA,
            });
        }
        assert.equal(h.store.state.status, STATUS.DEPLOYED);
        assert.equal(h.store.lock, null, 'the lock is released when the last node reports DEPLOYED');

        const read = await h.view();
        assert.equal(read.body.rollout.status, STATUS.DEPLOYED);
        assert.equal(read.body.nodes.filter(n => n.status === 'DEPLOYED').length, 3);
        assert.equal(read.body.lock, null);
    } finally {
        await h.close();
    }
});

// ── The read-only release view: signed, nonce-consuming, secret-free ───────

test('the release view refuses an unsigned request and an unknown release', async () => {
    const h = await harness();
    try {
        const unsigned = await fetch(`http://127.0.0.1:${h.port}/deploy/release?releaseId=${RELEASE}`);
        assert.equal(unsigned.status, 401);
        assert.equal((await unsigned.json()).error, 'missing_auth_headers');

        const signed = signRequest({ secret: SECRET, body: '' });
        const missing = await fetch(`http://127.0.0.1:${h.port}/deploy/release?releaseId=nope-r1`, {
            method: 'GET', headers: { ...signed.headers },
        });
        assert.equal(missing.status, 404);
        assert.equal((await missing.json()).error, 'release_not_prepared');

        const noId = signRequest({ secret: SECRET, body: '' });
        const bad = await fetch(`http://127.0.0.1:${h.port}/deploy/release`, {
            method: 'GET', headers: { ...noId.headers },
        });
        assert.equal(bad.status, 400);
    } finally {
        await h.close();
    }
});

test('the release view never leaks the control secret', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        const read = await h.view();
        assert.equal(read.body.ok, true);
        const serialized = JSON.stringify(read.body);
        assert.equal(serialized.includes(SECRET), false, 'the secret must never appear in a response');
        assert.equal(/token|secret|signature/i.test(serialized), false, 'no credential-shaped fields');
    } finally {
        await h.close();
    }
});

// ── The control CLI Section 1 runs ─────────────────────────────────────────

test('deploy-control status --expect-ready confirms the release and rejects a wrong SHA', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        const env = { ...process.env, DEPLOYMENT_CONTROL_SECRET: SECRET, GITHUB_ACTIONS: '' };
        const ok = await execFileAsync('node', [
            'scripts/deploy-control.js', 'status',
            '--url', `http://127.0.0.1:${h.port}`,
            '--release-id', RELEASE, '--sha', SHA, '--expect-ready',
        ], { env, cwd: path.join(__dirname, '..') });
        assert.match(ok.stdout, new RegExp(`release ${RELEASE}: READY`));

        const wrongSha = await execFileAsync('node', [
            'scripts/deploy-control.js', 'status',
            '--url', `http://127.0.0.1:${h.port}`,
            '--release-id', RELEASE, '--sha', OTHER_SHA, '--expect-ready',
        ], { env, cwd: path.join(__dirname, '..') }).catch(err => err);
        assert.equal(wrongSha.code, 1);
        assert.match(wrongSha.stderr, /expected/);

        const summary = await execFileAsync('node', [
            'scripts/deploy-control.js', 'status',
            '--url', `http://127.0.0.1:${h.port}`,
            '--release-id', RELEASE, '--sha', SHA, '--summary',
        ], { env, cwd: path.join(__dirname, '..') });
        assert.match(summary.stdout, /### Fleet state/);
        assert.match(summary.stdout, /Deployment lock: released/);
    } finally {
        await h.close();
    }
});

// ── A failed stage stops the rollout in the fleet, not just in the runner ───

test('a failed stage tells the fleet to stop and frees the lock', async () => {
    const h = await harness();
    try {
        assert.equal((await h.prepare({})).status, 200);
        assert.equal((await h.approve({})).status, 200);
        assert.equal((await h.deploy({})).status, 202);
        assert.ok(h.store.lock, 'the rollout holds the lock');

        // SN2 never reports back: the driver gives up on it.
        const result = await runRollout({
            nodes: [{ nodeId: 'sn2', url: `http://127.0.0.1:${h.port}` }],
            secret: SECRET, releaseId: RELEASE, commitSha: SHA, owner: 'workflow',
            // The node stages the release but never reports back; the abort
            // call itself goes to the real receiver.
            request: async (url, options) => {
                if (url.endsWith('/deploy/abort')) return fetch(url, options);
                if (url.endsWith('/deploy')) {
                    return { ok: true, status: 202, json: async () => ({ ok: true, accepted: true }) };
                }
                return { ok: true, status: 200, json: async () => ({ ok: true, status: 'RESTARTING' }) };
            },
            sleep: async () => {}, log: () => {}, nodeTimeoutMs: 1, now: () => Date.now(),
            abortOnFailure: true,
        });
        assert.equal(result.ok, false);
        assert.equal(result.failedAt, 'sn2');
        assert.equal(h.store.state.status, STATUS.FAILED, 'the fleet records the failure');
        assert.equal(h.store.lock, null, 'and the lock is released, so a retry can start');
    } finally {
        await h.close();
    }
});

test('the abort endpoint refuses an unsigned call and a finished rollout', async () => {
    const h = await harness();
    try {
        const unsigned = await fetch(`http://127.0.0.1:${h.port}/deploy/abort`, { method: 'POST' });
        assert.equal(unsigned.status, 401);

        assert.equal((await h.prepare({})).status, 200);
        // Not started yet: nothing to abort.
        const idle = await h.send('/deploy/abort', { releaseId: RELEASE, commitSha: SHA });
        assert.equal(idle.status, 409);
        assert.equal(idle.body.error, 'rollout_not_active');

        assert.equal((await h.approve({})).status, 200);
        assert.equal((await h.deploy({})).status, 202);
        const wrongSha = await h.send('/deploy/abort', { releaseId: RELEASE, commitSha: OTHER_SHA });
        assert.equal(wrongSha.status, 409);
        assert.equal(wrongSha.body.error, 'sha_mismatch');

        const stopped = await h.send('/deploy/abort', {
            releaseId: RELEASE, commitSha: SHA, nodeId: 'sn1', reason: 'stage timed out',
        });
        assert.equal(stopped.status, 200);
        assert.equal(stopped.body.status, STATUS.FAILED);
        assert.equal(h.store.lock, null);
    } finally {
        await h.close();
    }
});
