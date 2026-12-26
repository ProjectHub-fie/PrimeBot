// The handoff between "Record the approving GitHub account" and
// `deploy-control approve`: does the evidence the workflow verified actually
// reach the node, and does the node verify the SAME thing?
//
// The live failure this pins (run 51907738113, release 018664198ff6-r22):
//   step 7  -> "approved by rajyv13 (admin bypass) for 0186641…"      (worked)
//   step 12 -> "deploy-control: approval rejected (409): approval_not_verified
//               — deploy_approval_missing"
// The request carried the right release id, SHA and run id, and the run's review
// history holds one entry {state:'skipped', user:'rajyv13'}. The node rejected it
// because its BUILD predates the approval policy — it accepts only
// state "approved". Nothing was lost in the handoff: the two sides disagreed
// about what a passed gate looks like, and the 409 called it "missing".

const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');

const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { DeploymentCoordinator, STATUS } = require('../utils/deployment/coordinator');
const { verifyDeployApproval, approvalPolicy } = require('../utils/deployment/releaseVerifier');
const { explainRejection } = require('../scripts/deploy-control');

const SECRET = 'h'.repeat(40);
const SHA = 'e'.repeat(40);
const RUN_ID = 51907738113;
const REPO = 'ProjectHub-fie/PrimeBot';

function fakeStore() {
    const releases = new Map();
    const nonces = new Set();
    let state = {
        releaseId: null, commitSha: null, status: STATUS.IDLE, stage: null, approvedBy: null,
        approvedAt: null, startedAt: null, completedAt: null, failure: null,
        rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
    };
    return {
        releases,
        nonces,
        get state() { return state; },
        async registerRelease(rec) {
            const row = { preparedAt: new Date(), ...rec };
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
        async upsertNode({ releaseId, nodeId, status, stage = null, expectedSha = null }) {
            return { releaseId, nodeId, status, stage, expectedSha };
        },
        async listNodes() { return []; },
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async audit() {},
    };
}

const RUN = {
    id: RUN_ID,
    head_sha: SHA,
    event: 'workflow_dispatch',
    path: '.github/workflows/release-deploy.yml',
    repository: { full_name: REPO },
};

// The receiver's approval verification with only the GitHub call stubbed: the
// payload -> verifier-argument contract under test stays production code.
function approvalVerifierFor(approvals, seen) {
    return (args) => {
        seen.push(args);
        return verifyDeployApproval({
            ...args,
            api: async p => (p.endsWith('/approvals')
                ? { ok: true, status: 200, body: approvals }
                : { ok: true, status: 200, body: RUN }),
        });
    };
}

async function receiverWith(approvals, seen = []) {
    const store = fakeStore();
    const config = {
        enabled: true,
        nodeId: 'sn1',
        role: 'sn1',
        secret: SECRET,
        controlSecret: SECRET,
        controlSecretSource: 'DEPLOYMENT_CONTROL_SECRET',
        credentialMode: 'dual_secret',
        controlSecretPresent: true,
        webhookSecretPresent: true,
        port: 0,
        bind: '127.0.0.1',
        repoDir: path.join(os.tmpdir(), `primebot-handoff-${crypto.randomUUID()}`),
        restartCommand: null,
        restartTimeoutMs: 1000,
        healthTimeoutMs: 1000,
        replayWindowMs: 5 * 60 * 1000,
        lockTtlMs: 60_000,
        stageOrder: ['sn1'],
        githubRepo: REPO,
        githubToken: 'token',
        verifyRelease: true,
        releaseWorkflow: 'release-deploy.yml',
        requireVerifiedApproval: true,
        notifyUserId: null,
        allowDirtyCheckout: true,
    };
    const coordinator = new DeploymentCoordinator({
        store, config, logger: { warn() {}, log() {}, error() {} },
    });
    const receiver = createDeploymentReceiver({
        config,
        coordinator,
        store,
        gitOps: {
            async checkoutRevision(a) { return { commitSha: a.commitSha }; },
            async writeReleaseMarker() { return 'm'; },
        },
        verifyRelease: async () => ({ ok: true }),
        verifyApproval: approvalVerifierFor(approvals, seen),
        logger: { log() {}, warn() {}, error() {}, info() {} },
        buildInfo: () => ({ commitSha: SHA, releaseId: 'r' }),
    });
    await receiver.start();
    await coordinator.prepareRelease({
        releaseId: 'rel-h', commitSha: SHA, workflowRunId: 1, testsPassed: true,
    });
    return {
        receiver,
        coordinator,
        store,
        base: `http://127.0.0.1:${receiver.server.address().port}`,
    };
}

// The real CLI, invoked exactly as the workflow invokes it.
function runApproveCli({ base, mode, env = {} }) {
    const args = ['scripts/deploy-control.js', 'approve',
        '--url', base,
        '--release-id', 'rel-h',
        '--sha', SHA,
        '--deploy-run-id', String(RUN_ID)];
    if (mode) args.push('--approval-mode', mode);
    return new Promise((resolve) => {
        execFile(process.execPath, args, {
            cwd: path.join(__dirname, '..'),
            env: {
                ...process.env,
                DEPLOYMENT_CONTROL_SECRET: SECRET,
                DEPLOYMENT_WEBHOOK_SECRET: SECRET,
                ...env,
            },
        }, (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
    });
}

test('the CLI hands the run id and SHA straight through to the node verifier', async () => {
    const seen = [];
    const h = await receiverWith(
        [{ state: 'approved', submitted_at: '2026-12-26T06:10:00Z', user: { login: 'devprojecthub' } }],
        seen,
    );
    try {
        const run = await runApproveCli({ base: h.base });
        assert.equal(run.code, 0, run.stderr);
        assert.match(run.stdout, /approval recorded for rel-h by devprojecthub/);
        // Nothing is lost between the steps: the node verifies THIS run, THIS sha.
        assert.equal(seen.length, 1);
        assert.equal(Number(seen[0].deployRunId), RUN_ID);
        assert.equal(seen[0].commitSha, SHA);
        assert.equal(seen[0].repo, REPO);
        assert.ok(seen[0].token, 'the node verifies with its own token, never the caller\'s');
    } finally {
        await h.receiver.stop();
    }
});

test('an admin-bypass approval is recorded by a node whose build honours it', async () => {
    const h = await receiverWith([{ state: 'skipped', submitted_at: null, user: { login: 'rajyv13' } }]);
    try {
        const run = await runApproveCli({ base: h.base, mode: 'admin_bypass', env: { REQUIRE_ENVIRONMENT_REVIEW: '' } });
        assert.equal(run.code, 0, run.stderr);
        assert.match(run.stdout, /admin bypass/);
        assert.equal(h.store.state.approvedBy, 'rajyv13');
    } finally {
        await h.receiver.stop();
    }
});

test('a strict node refuses the same bypass, and the CLI names the build skew', async () => {
    const saved = process.env.REQUIRE_ENVIRONMENT_REVIEW;
    process.env.REQUIRE_ENVIRONMENT_REVIEW = 'true'; // what an older build does
    let h;
    try {
        h = await receiverWith([{ state: 'skipped', submitted_at: null, user: { login: 'rajyv13' } }]);
        const run = await runApproveCli({ base: h.base, mode: 'admin_bypass' });
        assert.notEqual(run.code, 0);
        const text = `${run.stdout}\n${run.stderr}`;
        assert.match(text, /approvalPolicy "review_required"/);
        assert.match(text, /git pull to main \+ restart/);
        // The preflight stopped before the signed write: nothing was approved.
        assert.equal(h.store.state.approvedBy, null);
    } finally {
        if (saved === undefined) delete process.env.REQUIRE_ENVIRONMENT_REVIEW;
        else process.env.REQUIRE_ENVIRONMENT_REVIEW = saved;
        if (h) await h.receiver.stop();
    }
});

test('the 409 a strict node returns is explained, not left as "missing"', () => {
    const text = explainRejection({
        status: 409,
        body: { ok: false, error: 'approval_not_verified', reason: 'deploy_approval_missing' },
    });
    assert.match(text, /approval_not_verified — deploy_approval_missing/);
    assert.match(text, /review recorded as "skipped" is the GitHub admin bypass/);
    assert.match(text, /state "approved"/);
    assert.match(text, /identity --url <node>/);
});

test('/deploy/identity advertises the build and the policy it applies', async () => {
    const h = await receiverWith([]);
    try {
        const res = await fetch(`${h.base}/deploy/identity`);
        assert.equal(res.status, 200);
        const body = await res.json();
        assert.equal(body.commitSha, SHA);
        assert.equal(body.approvalPolicy, approvalPolicy());
        assert.ok(['bypass_honoured', 'review_required'].includes(body.approvalPolicy));
    } finally {
        await h.receiver.stop();
    }
});
