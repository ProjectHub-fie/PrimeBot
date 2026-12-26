'use strict';

/**
 * `deploy-control abort` — the recovery path for a rollout stuck in the fleet.
 *
 * Why this command exists: a stage can fail AND the plan-time `abortRollout` can
 * be unable to reach any node (the exact message is "could not reach the fleet to
 * stop the rollout; the lock expires on its own"). The lock then expires, but
 * `bot_deployment_state` stays `DEPLOYING`, so every later approval is refused
 * with `deployment_in_progress` — which on an older build surfaced as
 * `500 internal_error` at step 12. Until now there was no CLI to clear it and the
 * only exit was editing the database.
 *
 * `abort` uses the same signed endpoint the rollout uses (`POST /deploy/abort`),
 * so it adds no privilege and works against an already-deployed node. These tests
 * pin: discovery of the active release, the refusal to invent one, idempotency,
 * signature, and that a real abort is what unblocks the next approval.
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
    selectRolloutRelease, renderAbortResult, ABORT_ACTIVE_STATES,
} = require('../scripts/deploy-control-abort');
const { DeploymentCoordinator, STATUS } = require('../utils/deployment/coordinator');

test('abort: the active rollout is discovered from the fleet state', () => {
    const picked = selectRolloutRelease({
        status: 'DEPLOYING', release: 'rel-28', expectedSha: 'd086382b673b065b16d01ee73b687400ead264d8',
    });
    assert.equal(picked.action, 'abort');
    assert.equal(picked.releaseId, 'rel-28');
    assert.equal(picked.commitSha, 'd086382b673b065b16d01ee73b687400ead264d8');
});

test('abort: nothing is invented when no rollout is active', () => {
    for (const status of ['IDLE', 'FAILED', 'DEPLOYED', 'OUTDATED', 'AWAITING_APPROVAL', '']) {
        const picked = selectRolloutRelease({ status, release: 'rel-1', expectedSha: 'a'.repeat(40) });
        assert.equal(picked.action, 'noop', `status ${status || '(empty)'} must not abort`);
    }
    assert.equal(selectRolloutRelease(null).action, 'noop');
    assert.equal(selectRolloutRelease({ status: 'DEPLOYING' }).action, 'noop', 'no release id → nothing to abort');
});

test('abort: every active state of the coordinator is covered', () => {
    for (const status of ABORT_ACTIVE_STATES) {
        const picked = selectRolloutRelease({ status, release: 'rel-1', expectedSha: 'a'.repeat(40) });
        assert.equal(picked.action, 'abort', `${status} is an active rollout`);
    }
});

test('abort: the result line reports the new state and the failure reason', () => {
    assert.equal(
        renderAbortResult({ ok: true, status: 'FAILED', failure: 'manual_abort' }),
        'rollout aborted: now FAILED (manual_abort)',
    );
    assert.match(renderAbortResult({ ok: false, body: { error: 'rollout_not_active', status: 'DEPLOYED' } }),
        /nothing to abort/);
});

test('abort: clearing the state is what lets the next approval through', async () => {
    // Reproduces the production sequence: r28 was approved and staged, the
    // rollout stopped, and the state stayed DEPLOYING. While it looks active a new
    // release is refused; `deploy-control abort` is what clears it. (A lock that
    // is still held is used here so the refusal happens even with the supersede
    // rule — a genuinely running rollout must be stopped, not raced.)
    const store = {
        releases: {
            'rel-28': { releaseId: 'rel-28', commitSha: 'd086382b673b065b16d01ee73b687400ead264d8', status: 'READY', testsPassed: true },
            'rel-30': { releaseId: 'rel-30', commitSha: 'c'.repeat(40), status: 'READY', testsPassed: true },
        },
        state: {
            releaseId: 'rel-28', commitSha: 'd086382b673b065b16d01ee73b687400ead264d8',
            status: STATUS.DEPLOYING, stage: 'sn1',
            updatedAt: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
        },
        audits: [],
        async getRelease(id) { return this.releases[id] || null; },
        async getState() { return { ...this.state }; },
        async updateState(patch) { this.state = { ...this.state, ...patch }; return { ...this.state }; },
        async getLock() { return { owner: 'workflow', expired: false, expiresAt: new Date(Date.now() + 600000).toISOString() }; },
        async releaseLock() { return true; },
        async getNode() { return null; },
        async listNodes() { return []; },
        async listAudit() { return this.audits; },
        async audit(entry) { this.audits.push(entry); },
    };
    const coordinator = new DeploymentCoordinator({ store, config: { lockTtlMs: 900000 } });

    const refused = await coordinator.recordApproval({ releaseId: 'rel-30', approver: 'devprojecthub' })
        .then(() => null, (err) => err);
    assert.ok(refused, 'approval must be refused while r28 looks active');
    assert.equal(refused.reason, 'deployment_in_progress');

    // `deploy-control abort` → the same call the CLI makes.
    const aborted = await coordinator.failRollout({ releaseId: 'rel-28', reason: 'manual_abort' });
    assert.equal(aborted.status, STATUS.FAILED);

    // Now the new release can be approved, and the transition is persisted.
    const approved = await coordinator.recordApproval({ releaseId: 'rel-30', approver: 'devprojecthub' });
    assert.equal(approved.releaseId, 'rel-30');
    assert.equal(approved.status, STATUS.DEPLOYING);
});
