// Manual approval + multi-node deployment: coordinator state machine.
//
// Exercises the real DeploymentCoordinator against an in-memory store with the
// same contract as utils/deployment/store.js (the SQL version is exercised by
// the receiver tests through the same interface). Covered here:
//   - only a prepared, tested release can start;
//   - stages run in order and never in parallel;
//   - a failure stops the rollout before the next node;
//   - a node is DEPLOYED only when it reports the approved SHA;
//   - a rollback is offered only when a previous release is known.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
    DeploymentCoordinator, DeploymentError, STATUS, NODE_STATUS,
} = require('../utils/deployment/coordinator');

const SHA_A = 'a'.repeat(40);
const SHA_B = 'b'.repeat(40);

function memoryStore() {
    const releases = new Map();
    const nodes = new Map(); // `${releaseId}|${nodeId}`
    const auditLog = [];
    let state = {
        releaseId: null, commitSha: null, status: STATUS.IDLE, stage: null, approvedBy: null,
        approvedAt: null, startedAt: null, completedAt: null, failure: null,
        rollbackStatus: null, rollbackReleaseId: null, updatedAt: null,
    };
    let lock = null;
    return {
        releases, nodes, auditLog,
        get state() { return state; },
        get lock() { return lock; },
        async registerRelease(rec) {
            const row = { preparedAt: new Date(), manifest: null, workflowUrl: null, ...rec };
            releases.set(rec.releaseId, row);
            return row;
        },
        async getRelease(id) { return releases.get(id) || null; },
        async latestRelease() { return [...releases.values()].pop() || null; },
        async setReleaseStatus(id, status) {
            const row = releases.get(id);
            if (row) row.status = status;
            return row || null;
        },
        async getState() { return { ...state }; },
        async updateState(patch) { state = { ...state, ...patch }; return { ...state }; },
        async upsertNode({ releaseId, nodeId, status, stage = null, expectedSha = null,
            runningSha = null, error = null, detail = null, bumpAttempts = false }) {
            const key = `${releaseId}|${nodeId}`;
            const prev = nodes.get(key) || {
                releaseId, nodeId, status: NODE_STATUS.PENDING, stage: null, expectedSha: null,
                runningSha: null, error: null, detail: null, attempts: 0,
            };
            const next = {
                ...prev,
                status,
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
        async listNodes(releaseId) {
            return [...nodes.values()].filter(n => n.releaseId === releaseId);
        },
        async getNode(releaseId, nodeId) { return nodes.get(`${releaseId}|${nodeId}`) || null; },
        async acquireLock({ releaseId, commitSha, owner, stage, ttlMs }) {
            if (lock && lock.expiresAt > Date.now() && !(lock.releaseId === releaseId && lock.owner === owner)) {
                return { ok: false, reason: 'deployment_lock_held', lock };
            }
            lock = { releaseId, commitSha, owner, stage, expiresAt: Date.now() + ttlMs };
            return { ok: true, lock };
        },
        async renewLock({ releaseId, owner }) {
            if (!lock || lock.releaseId !== releaseId || lock.owner !== owner) return false;
            lock.expiresAt = Date.now() + 60_000;
            return true;
        },
        async releaseLock({ releaseId = null, owner = null } = {}) {
            if (!lock) return;
            if (releaseId && owner && (lock.releaseId !== releaseId || lock.owner !== owner)) return;
            if (releaseId && !owner && lock.releaseId !== releaseId) return;
            lock = null;
        },
        async getLock() { return lock; },
        async consumeNonce() { return true; },
        async audit(entry) { auditLog.push(entry); },
        async listAudit() { return auditLog; },
    };
}

function makeCoordinator(store) {
    return new DeploymentCoordinator({
        store,
        config: { stageOrder: ['sn1', 'sn2', 'sn3'], lockTtlMs: 60_000 },
        logger: { warn() {}, log() {}, error() {} },
    });
}

async function approvedRelease(store, coordinator, { releaseId = 'rel-1', commitSha = SHA_A } = {}) {
    await coordinator.prepareRelease({ releaseId, commitSha, workflowRunId: 42, testsPassed: true });
    await coordinator.recordApproval({ releaseId, approver: 'owner' });
    return releaseId;
}

test('coordinator: a prepared but unapproved release cannot start a rollout', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    await coordinator.prepareRelease({ releaseId: 'rel-1', commitSha: SHA_A, testsPassed: true });

    await assert.rejects(
        () => coordinator.beginRollout({ releaseId: 'rel-1', commitSha: SHA_A, owner: 'wf' }),
        (err) => err instanceof DeploymentError && err.reason === 'approval_required',
    );
    assert.equal(store.state.status, STATUS.AWAITING_APPROVAL);
});

test('coordinator: a release with failing tests is marked FAILED and cannot be approved', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    await coordinator.prepareRelease({ releaseId: 'rel-1', commitSha: SHA_A, testsPassed: false });

    assert.equal(store.releases.get('rel-1').status, 'FAILED');
    assert.equal(store.state.status, STATUS.FAILED);
    await assert.rejects(
        () => coordinator.recordApproval({ releaseId: 'rel-1', approver: 'owner' }),
        (err) => err instanceof DeploymentError && err.reason === 'release_not_ready',
    );
});

test('coordinator: rollout advances sn1 -> sn2 -> sn3 and finishes DEPLOYED', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);

    const started = await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    assert.equal(started.stage, 'sn1');

    await coordinator.nodeStarted({ releaseId, nodeId: 'sn1' });
    await coordinator.nodeResult({ releaseId, nodeId: 'sn1', status: NODE_STATUS.DEPLOYED, reportedSha: SHA_A });
    assert.equal(store.state.stage, 'sn2');

    await coordinator.nodeStarted({ releaseId, nodeId: 'sn2' });
    await coordinator.nodeResult({ releaseId, nodeId: 'sn2', status: NODE_STATUS.DEPLOYED, reportedSha: SHA_A });
    assert.equal(store.state.stage, 'sn3');

    await coordinator.nodeStarted({ releaseId, nodeId: 'sn3' });
    await coordinator.nodeResult({ releaseId, nodeId: 'sn3', status: NODE_STATUS.DEPLOYED, reportedSha: SHA_A });

    assert.equal(store.state.status, STATUS.DEPLOYED);
    assert.equal(store.state.stage, 'DONE');
    assert.equal(store.lock, null, 'the lock is released when the rollout completes');
    const sync = await coordinator.verifySynchronized(releaseId);
    assert.equal(sync.ok, true);
    assert.deepEqual(sync.nodes.map(n => n.nodeId), ['sn1', 'sn2', 'sn3']);
});

test('coordinator: a rollout setup database failure releases its lock for an idempotent retry', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    const upsertNode = store.upsertNode.bind(store);
    store.upsertNode = async (params) => {
        if (params.nodeId === 'sn2') throw Object.assign(new Error('database failure'), { code: '42P08' });
        return upsertNode(params);
    };

    await assert.rejects(
        () => coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' }),
        (error) => error.code === '42P08',
    );
    assert.equal(store.lock, null, 'a failed setup must not hold the persistent rollout lock');
    assert.equal(store.state.status, STATUS.DEPLOYING, 'approval state remains unchanged until rollout setup completes');
    assert.equal(store.state.startedAt, null);
    assert.equal((await store.getNode(releaseId, 'sn1')).status, NODE_STATUS.PENDING);

    store.upsertNode = upsertNode;
    const retry = await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    assert.equal(retry.stage, 'sn1');
    assert.equal(store.lock.releaseId, releaseId);
});

test('coordinator: a failure on sn1 stops the rollout and sn2/sn3 are never touched', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    await coordinator.nodeStarted({ releaseId, nodeId: 'sn1' });

    await coordinator.nodeResult({
        releaseId, nodeId: 'sn1', status: NODE_STATUS.FAILED, error: 'checkout_failed',
    });

    assert.equal(store.state.status, STATUS.FAILED);
    assert.match(store.state.failure, /sn1: checkout_failed/);
    assert.equal(store.lock, null, 'the lock is released so a retry is possible');
    const sn2 = await store.getNode(releaseId, 'sn2');
    const sn3 = await store.getNode(releaseId, 'sn3');
    assert.equal(sn2.status, NODE_STATUS.PENDING);
    assert.equal(sn3.status, NODE_STATUS.PENDING);
});

test('coordinator: a failure on sn2 prevents the sn3 stage entirely', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    await coordinator.nodeResult({ releaseId, nodeId: 'sn1', status: NODE_STATUS.DEPLOYED, reportedSha: SHA_A });

    await coordinator.nodeResult({ releaseId, nodeId: 'sn2', status: NODE_STATUS.FAILED, error: 'health_timeout' });

    assert.equal(store.state.status, STATUS.FAILED);
    assert.equal(store.state.stage, 'sn2', 'the failed stage is recorded, not advanced');
    assert.equal((await store.getNode(releaseId, 'sn3')).status, NODE_STATUS.PENDING);
});

test('coordinator: a node that reports a different SHA is STALE and stops the rollout', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });

    await assert.rejects(
        () => coordinator.nodeResult({
            releaseId, nodeId: 'sn1', status: NODE_STATUS.DEPLOYED, reportedSha: SHA_B,
        }),
        (err) => err instanceof DeploymentError && err.reason === 'stale_node',
    );
    assert.equal((await store.getNode(releaseId, 'sn1')).status, NODE_STATUS.STALE);
    assert.equal(store.state.status, STATUS.FAILED);
    assert.match(store.state.failure, /stale node/);
});

test('coordinator: a node that reports no SHA at all cannot be marked DEPLOYED', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });

    await assert.rejects(
        () => coordinator.nodeResult({ releaseId, nodeId: 'sn1', status: NODE_STATUS.DEPLOYED, reportedSha: null }),
        (err) => err.reason === 'stale_node',
    );
});

test('coordinator: the requested SHA must match the prepared release exactly', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);

    await assert.rejects(
        () => coordinator.beginRollout({ releaseId, commitSha: SHA_B, owner: 'wf' }),
        (err) => err.reason === 'sha_mismatch',
    );
});

test('coordinator: an unknown release is rejected, never deployed', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    await assert.rejects(
        () => coordinator.beginRollout({ releaseId: 'ghost', commitSha: SHA_A, owner: 'wf' }),
        (err) => err.reason === 'release_not_prepared',
    );
});

test('coordinator: a second release cannot start while a rollout is in progress', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const first = await approvedRelease(store, coordinator, { releaseId: 'rel-1', commitSha: SHA_A });
    await coordinator.beginRollout({ releaseId: first, commitSha: SHA_A, owner: 'wf-1' });
    await coordinator.prepareRelease({ releaseId: 'rel-2', commitSha: SHA_B, testsPassed: true });

    // Even a fully approved second release is refused mid-rollout.
    await assert.rejects(
        () => coordinator.recordApproval({ releaseId: 'rel-2', approver: 'owner' }),
        (err) => err.reason === 'deployment_in_progress',
    );
    await assert.rejects(
        () => coordinator.beginRollout({ releaseId: 'rel-2', commitSha: SHA_B, owner: 'wf-2' }),
        (err) => ['deployment_in_progress', 'deployment_lock_held', 'approval_required'].includes(err.reason),
    );
});

test('coordinator: the database lock itself refuses a second owner', async () => {
    const store = memoryStore();
    const first = await store.acquireLock({
        releaseId: 'rel-1', commitSha: SHA_A, owner: 'wf-1', stage: 'sn1', ttlMs: 60_000,
    });
    assert.equal(first.ok, true);
    const second = await store.acquireLock({
        releaseId: 'rel-2', commitSha: SHA_B, owner: 'wf-2', stage: 'sn1', ttlMs: 60_000,
    });
    assert.equal(second.ok, false);
    assert.equal(second.reason, 'deployment_lock_held');
});

test('coordinator: the same release can resume its own rollout (idempotent begin)', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    const again = await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    assert.equal(again.stage, 'sn1');
});

test('coordinator: rollback is unavailable without a known previous release', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });

    await coordinator.failRollout({ releaseId, nodeId: 'sn1', reason: 'boom' });
    assert.equal(store.state.status, STATUS.FAILED);
    assert.equal(store.state.rollbackStatus, 'UNAVAILABLE');
});

test('coordinator: rollback is offered when the previous release is known and supported', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    // rel-old is a finished rollout: that is the state a rollback would return to.
    await coordinator.prepareRelease({ releaseId: 'rel-old', commitSha: SHA_B, testsPassed: true });
    await coordinator.recordApproval({ releaseId: 'rel-old', approver: 'owner' });
    await coordinator.beginRollout({ releaseId: 'rel-old', commitSha: SHA_B, owner: 'wf' });
    for (const nodeId of ['sn1', 'sn2', 'sn3']) {
        await coordinator.nodeResult({ releaseId: 'rel-old', nodeId, status: NODE_STATUS.DEPLOYED, reportedSha: SHA_B });
    }
    assert.equal(store.state.status, STATUS.DEPLOYED);

    const releaseId = await approvedRelease(store, coordinator, { releaseId: 'rel-new', commitSha: SHA_A });
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });

    await coordinator.failRollout({
        releaseId, nodeId: 'sn1', reason: 'boom', previousReleaseId: 'rel-old', rollbackSupported: true,
    });
    assert.equal(store.state.status, STATUS.ROLLBACK);
    assert.equal(store.state.rollbackStatus, 'AVAILABLE');
    assert.equal(store.state.rollbackReleaseId, 'rel-old');
});

test('coordinator: a node that needs a manual restart is not a success', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });

    await coordinator.nodeResult({
        releaseId, nodeId: 'sn1', status: NODE_STATUS.RESTART_REQUIRED, error: 'restart_command_unconfigured',
    });
    assert.equal(store.state.status, STATUS.FAILED);
    assert.equal((await store.getNode(releaseId, 'sn2')).status, NODE_STATUS.PENDING);
});

test('coordinator: invalid release ids and short SHAs are rejected at preparation', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    await assert.rejects(
        () => coordinator.prepareRelease({ releaseId: 'bad id!', commitSha: SHA_A, testsPassed: true }),
        (err) => err.reason === 'invalid_release_id',
    );
    await assert.rejects(
        () => coordinator.prepareRelease({ releaseId: 'rel-1', commitSha: 'abc123', testsPassed: true }),
        (err) => err.reason === 'invalid_commit_sha',
    );
});

test('coordinator: every transition is audited', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });
    await coordinator.nodeResult({ releaseId, nodeId: 'sn1', status: NODE_STATUS.DEPLOYED, reportedSha: SHA_A });

    const events = store.auditLog.map(entry => entry.event);
    assert.deepEqual(events, ['release_prepared', 'release_approved', 'rollout_started', 'node_deployed']);
});

test('coordinator: a release left behind by main is marked OUTDATED, not deployed', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    await coordinator.prepareRelease({ releaseId: 'rel-1', commitSha: SHA_A, testsPassed: true });

    const state = await coordinator.markOutdated({ releaseId: 'rel-1', mainSha: SHA_B, actor: 'owner' });
    assert.equal(state.status, STATUS.OUTDATED);
    assert.match(state.failure, /main moved to bbbbbbbbbbbb/);

    // An outdated release can be neither approved nor rolled out.
    await assert.rejects(
        () => coordinator.recordApproval({ releaseId: 'rel-1', approver: 'owner' }),
        (err) => err.reason === 'release_outdated',
    );
    await assert.rejects(
        () => coordinator.beginRollout({ releaseId: 'rel-1', commitSha: SHA_A, owner: 'wf' }),
        (err) => ['approval_required', 'release_outdated'].includes(err.reason),
    );
});

test('coordinator: an outdated release cannot be marked while a rollout is running', async () => {
    const store = memoryStore();
    const coordinator = makeCoordinator(store);
    const releaseId = await approvedRelease(store, coordinator);
    await coordinator.beginRollout({ releaseId, commitSha: SHA_A, owner: 'wf' });

    await assert.rejects(
        () => coordinator.markOutdated({ releaseId, mainSha: SHA_B }),
        (err) => err.reason === 'deployment_in_progress',
    );
});
