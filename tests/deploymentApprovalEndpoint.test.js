'use strict';

/**
 * `POST /deploy/approve` — the endpoint that answered `500 internal_error`.
 *
 * Root cause reproduced here: `DeploymentCoordinator.recordApproval` signals an
 * expected refusal by throwing `DeploymentError` (carrying `reason` + `status`),
 * and the receiver's request router turned EVERY throw into
 * `500 internal_error`. So a stale `deploying` state left behind by a rollout
 * whose fleet-stop could not reach a node (`deployment_in_progress`) — or an
 * outdated release (`release_outdated`) — reached the operator as an opaque
 * server fault with no reason and nothing to act on.
 *
 * These tests pin the whole contract: the right code per failure, the exception
 * diagnostics, the persisted transition, and idempotency.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { createDeploymentReceiver } = require('../utils/deployment/receiver');
const { DeploymentCoordinator, DeploymentError, NODE_STATUS, STATUS } = require('../utils/deployment/coordinator');
const { signRequest } = require('../utils/deployment/auth');

const SHA = 'd086382b673b065b16d01ee73b687400ead264d8';
const OTHER_SHA = 'b'.repeat(40);
const SECRET = 'approval-endpoint-test-secret-0123456789';

function captureLogger() {
    const entries = [];
    const record = (level) => (...args) => entries.push({ level, line: args.join(' ') });
    return { entries, log: record('log'), warn: record('warn'), error: record('error') };
}

/** In-memory store with the same contract the receivers rely on. */
function memoryStore({
    release = { releaseId: 'rel-1', commitSha: SHA, status: 'READY', testsPassed: true },
    state = { releaseId: 'rel-1', commitSha: SHA, status: STATUS.AWAITING_APPROVAL, stage: 'PREPARE',
        approvedBy: null, approvedAt: null, updatedAt: new Date(Date.now() - 60_000).toISOString() },
    lock = null,
    getStateFails = false,
    updateStateFails = false,
} = {}) {
    const nonces = new Set();
    const audits = [];
    const transitions = [];
    let current = { ...state };
    return {
        audits, transitions,
        get current() { return current; },
        set current(next) { current = { ...next }; },
        async consumeNonce(nonce) {
            if (nonces.has(nonce)) return false;
            nonces.add(nonce);
            return true;
        },
        async getRelease(id) { return release && release.releaseId === id ? release : null; },
        async getState() {
            if (getStateFails) throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), { code: 'ECONNREFUSED' });
            return { ...current };
        },
        async updateState(patch) {
            if (updateStateFails) {
                throw Object.assign(new Error('relation "bot_deployment_state" does not exist'), { code: '42P01' });
            }
            current = { ...current, ...patch, updatedAt: new Date().toISOString() };
            transitions.push({ ...patch });
            return { ...current };
        },
        async getLock() { return lock; },
        async getNode() { return { status: NODE_STATUS.PENDING }; },
        async setNode() {},
        async listNodes() { return []; },
        async listAudit() { return audits; },
        async audit(entry) { audits.push(entry); },
    };
}

async function harness({ storeOptions = {}, config = {}, verifyApproval } = {}) {
    const repoDir = require('node:os').tmpdir();
    const logger = captureLogger();
    const store = memoryStore(storeOptions);
    const configFull = {
        enabled: true, requested: true, problems: [],
        nodeId: 'sn1', role: 'sn1', repoDir,
        secret: SECRET, controlSecret: SECRET,
        bind: '127.0.0.1', port: 0, replayWindowMs: 5 * 60 * 1000,
        restartCommand: null, githubToken: 'test-token', env: {},
        githubRepo: 'ProjectHub-fie/PrimeBot', deployWorkflow: 'release-deploy.yml',
        requireVerifiedApproval: true, lockTtlMs: 15 * 60 * 1000,
        ...config,
    };
    const coordinator = new DeploymentCoordinator({ store, config: configFull, logger });
    const receiver = createDeploymentReceiver({
        config: configFull,
        coordinator,
        store,
        gitOps: {},
        verifyRelease: async () => ({ ok: true }),
        verifyApproval: verifyApproval || (async () => ({
            ok: true, approver: 'devprojecthub', bypassed: true, reason: null,
        })),
        logger,
        buildInfo: () => ({ commitSha: SHA, releaseId: 'rel-1' }),
    });
    await receiver.start();
    const { port } = receiver.server.address();
    return {
        store, coordinator, logger, config: configFull, port,
        async approve(payload = { releaseId: 'rel-1', commitSha: SHA, deployRunId: 51968340726 }) {
            const body = JSON.stringify(payload);
            const signed = signRequest({ secret: SECRET, body });
            const res = await fetch(`http://127.0.0.1:${port}/deploy/approve`, {
                method: 'POST',
                headers: { ...signed.headers, 'content-type': 'application/json' },
                body,
            });
            return { status: res.status, body: await res.json() };
        },
        async close() { await receiver.stop(); },
    };
}

test('approve: a verified approval records the transition and persists it before answering', async () => {
    const h = await harness();
    try {
        const res = await h.approve();
        assert.equal(res.status, 200);
        assert.equal(res.body.ok, true);
        assert.equal(res.body.approver, 'devprojecthub');
        assert.equal(res.body.status, STATUS.DEPLOYING);
        assert.equal(res.body.stage, 'sn1');
        assert.equal(res.body.source, 'github_admin_bypass');
        assert.ok(res.body.requestId, 'the response carries the request id');

        // Persisted, not just returned: the rollout reads this row, not the body.
        assert.equal(h.store.current.releaseId, 'rel-1');
        assert.equal(h.store.current.status, STATUS.DEPLOYING);
        assert.equal(h.store.current.approvedBy, 'devprojecthub');
        assert.equal(h.store.transitions.length, 1, 'exactly one state transition');
        assert.ok(h.store.audits.some(a => a.event === 'release_approved'));
    } finally { await h.close(); }
});

test('approve: an unsigned or badly signed request never reaches the handler', async () => {
    const h = await harness();
    try {
        const body = JSON.stringify({ releaseId: 'rel-1', commitSha: SHA });
        const signed = signRequest({ secret: 'x'.repeat(40), body });
        const res = await fetch(`http://127.0.0.1:${h.port}/deploy/approve`, {
            method: 'POST', headers: { ...signed.headers, 'content-type': 'application/json' }, body,
        });
        assert.equal(res.status, 401);
        assert.equal((await res.json()).error, 'bad_signature');
        assert.equal(h.store.transitions.length, 0, 'nothing approved');
    } finally { await h.close(); }
});

test('approve: missing metadata is a 400, an unknown release a 404, a wrong SHA a 409', async () => {
    const h = await harness();
    try {
        const missing = await h.approve({ releaseId: 'rel-1' });
        assert.equal(missing.status, 400);
        assert.equal(missing.body.error, 'invalid_payload');

        const unknown = await h.approve({ releaseId: 'rel-nope', commitSha: SHA });
        assert.equal(unknown.status, 404);
        assert.equal(unknown.body.error, 'release_not_prepared');

        const wrongSha = await h.approve({ releaseId: 'rel-1', commitSha: OTHER_SHA });
        assert.equal(wrongSha.status, 409);
        assert.equal(wrongSha.body.error, 'sha_mismatch');

        assert.equal(h.store.transitions.length, 0);
    } finally { await h.close(); }
});

test('approve: an unverified approval is refused with its reason, never recorded', async () => {
    const h = await harness({
        verifyApproval: async () => ({ ok: false, reason: 'deploy_approval_missing' }),
    });
    try {
        const res = await h.approve();
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'approval_not_verified');
        assert.equal(res.body.reason, 'deploy_approval_missing');
        assert.equal(h.store.transitions.length, 0);
    } finally { await h.close(); }
});

test('approve: a duplicate request is idempotent — one transition, one approval', async () => {
    const h = await harness();
    try {
        const first = await h.approve();
        const second = await h.approve();
        assert.equal(first.status, 200);
        assert.equal(second.status, 200);
        assert.equal(h.store.transitions.length, 1, 'the second approval must not reset the stage');
        assert.equal(h.store.current.stage, 'sn1');
        assert.equal(h.store.audits.filter(a => a.event === 'release_approved').length, 1);
    } finally { await h.close(); }
});

test('approve: a stale active rollout is superseded instead of answering 500 forever', async () => {
    // The production shape: the previous rollout stopped, its fleet-stop could not
    // reach any node, so the state stayed DEPLOYING with an expired lock.
    const h = await harness({
        storeOptions: {
            state: {
                releaseId: 'rel-previous', commitSha: OTHER_SHA, status: STATUS.DEPLOYING,
                stage: 'sn1', approvedBy: 'owner', approvedAt: new Date().toISOString(),
                updatedAt: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
            },
            lock: { owner: 'workflow', expired: true, expiresAt: new Date(Date.now() - 1800_000).toISOString() },
        },
    });
    try {
        const res = await h.approve();
        assert.equal(res.status, 200, 'the approval must not be blocked by an abandoned rollout');
        assert.equal(h.store.current.releaseId, 'rel-1');
        assert.equal(h.store.current.status, STATUS.DEPLOYING);
        const supersede = h.store.audits.find(a => a.event === 'stale_rollout_superseded');
        assert.ok(supersede, 'superseding is audited, never silent');
        assert.equal(supersede.releaseId, 'rel-previous');
        assert.equal(supersede.detail.supersededBy, 'rel-1');
    } finally { await h.close(); }
});

test('approve: a genuinely live rollout is still refused with 409 deployment_in_progress', async () => {
    const h = await harness({
        storeOptions: {
            state: {
                releaseId: 'rel-previous', commitSha: OTHER_SHA, status: STATUS.DEPLOYING,
                stage: 'sn2', updatedAt: new Date().toISOString(),
            },
            // Lock held until the future: the rollout is really running.
            lock: { owner: 'workflow', expired: false, expiresAt: new Date(Date.now() + 600_000).toISOString() },
        },
    });
    try {
        const res = await h.approve();
        assert.equal(res.status, 409, 'a live rollout is never preempted');
        assert.equal(res.body.error, 'deployment_in_progress');
        assert.match(res.body.reason, /rel-previous is DEPLOYING/);
        assert.ok(res.body.requestId, 'the refusal carries the correlation id');
        assert.equal(h.store.current.releaseId, 'rel-previous', 'state untouched');
        assert.equal(h.store.audits.filter(a => a.event === 'stale_rollout_superseded').length, 0);
    } finally { await h.close(); }
});

test('approve: an outdated release is a 409 release_outdated, not a 500', async () => {
    const h = await harness({
        storeOptions: {
            state: {
                releaseId: 'rel-1', commitSha: SHA, status: STATUS.OUTDATED,
                stage: 'PREPARE', updatedAt: new Date().toISOString(),
            },
        },
    });
    try {
        const res = await h.approve();
        assert.equal(res.status, 409);
        assert.equal(res.body.error, 'release_outdated');
        assert.equal(h.store.transitions.length, 0);
    } finally { await h.close(); }
});

test('approve: a database failure surfaces as 503 with the SQLSTATE and a stack, never a silent success', async () => {
    const h = await harness({ storeOptions: { updateStateFails: true } });
    try {
        const res = await h.approve();
        assert.equal(res.status, 503);
        assert.equal(res.body.error, 'database_error');
        assert.equal(res.body.code, '42P01');
        const logged = h.logger.entries.filter(e => e.line.includes('receiver_exception'));
        assert.equal(logged.length, 1);
        const record = JSON.parse(logged[0].line.replace(/^\[DEPLOY\]\s*sn1:\s*/, ''));
        assert.equal(record.error.name, 'Error');
        assert.equal(record.error.code, '42P01');
        assert.ok(Array.isArray(record.error.stack) && record.error.stack.length > 0, 'the stack is logged');
        assert.ok(record.requestId, 'the log carries the request id');
        assert.equal(record.error.code === '42P01', true);
        // No secrets in the diagnostic.
        assert.equal(logged[0].line.includes(SECRET), false);
    } finally { await h.close(); }
});

test('approve: an approval that does not persist is never reported as success', async () => {
    const h = await harness();
    try {
        // recordApproval succeeds in memory, then the re-read shows the old row:
        // a replica lag / silent write failure must not release the rollout.
        const originalUpdate = h.store.updateState.bind(h.store);
        let calls = 0;
        h.store.updateState = async (patch) => {
            calls += 1;
            const result = await originalUpdate(patch);
            if (calls === 1) {
                // Simulate the write not being visible: restore the previous state.
                h.store.current = {
                    releaseId: 'rel-1', commitSha: SHA, status: STATUS.AWAITING_APPROVAL,
                    stage: 'PREPARE', updatedAt: new Date().toISOString(),
                };
            }
            return result;
        };
        const res = await h.approve();
        assert.equal(res.status, 500);
        assert.equal(res.body.error, 'approval_not_persisted');
        assert.ok(res.body.requestId);
    } finally { await h.close(); }
});

test('approve: records who approved, and a bypass is labelled as one', async () => {
    const reviewed = await harness({
        verifyApproval: async () => ({ ok: true, approver: 'devprojecthub', bypassed: false }),
    });
    try {
        const res = await reviewed.approve();
        assert.equal(res.status, 200);
        assert.equal(res.body.source, 'github_environment');
        assert.equal(reviewed.store.current.approvedBy, 'devprojecthub');
    } finally { await reviewed.close(); }

    const bypass = await harness();
    try {
        const res = await bypass.approve();
        assert.equal(res.body.source, 'github_admin_bypass');
        assert.match(bypass.logger.entries.map(e => e.line).join('\n'), /ADMIN BYPASS/);
    } finally { await bypass.close(); }
});

test('approve: the receiver logs the decision with ids but never the secret', async () => {
    const h = await harness();
    try {
        await h.approve();
        const text = h.logger.entries.map(e => e.line).join('\n');
        assert.match(text, /github_verification_decision/);
        assert.match(text, /approval_recorded/);
        assert.match(text, /request/);
        assert.equal(text.includes(SECRET), false, 'the shared secret never reaches a log line');
    } finally { await h.close(); }
});

test('stale-rollout detection is conservative: live lock or fresh state never supersedes', () => {
    const coordinator = new DeploymentCoordinator({ store: {}, config: { lockTtlMs: 15 * 60 * 1000 } });
    const old = { status: STATUS.DEPLOYING, updatedAt: new Date(Date.now() - 60 * 60 * 1000).toISOString() };
    const fresh = { status: STATUS.DEPLOYING, updatedAt: new Date().toISOString() };

    assert.equal(coordinator.staleRollout(old, { expired: false }).stale, false, 'live lock wins');
    assert.equal(coordinator.staleRollout(fresh, { expired: true }).stale, false, 'recent state is not stale');
    assert.equal(coordinator.staleRollout(old, { expired: true }).stale, true);
    assert.equal(coordinator.staleRollout(old, null).stale, true, 'no lock at all is expired');
    assert.equal(coordinator.staleRollout({ status: STATUS.DEPLOYING }, null).stale, true,
        'an unknown updatedAt cannot be trusted as fresh');
});

test('DeploymentError keeps its http status so the router can map it', () => {
    assert.equal(new DeploymentError('deployment_in_progress', 'busy').status, 409);
    assert.equal(new DeploymentError('invalid_release_id', 'bad', 400).status, 400);
    assert.equal(new DeploymentError('release_not_prepared', 'missing', 404).status, 404);
});
