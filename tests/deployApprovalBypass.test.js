// The `production` gate can be satisfied WITHOUT a review, and that used to be
// indistinguishable from "nobody approved".
//
// The live environment (verified through the API on 2026-12-26) requires
// reviewers [devprojecthub, rajyv13] with prevent_self_review: true and
// can_admins_bypass: true. Run 51903399279 was started by rajyv13 — a required
// reviewer, who therefore may not approve their own run — and admin bypass let
// it through anyway: GitHub's review history holds a single entry,
//   { state: 'skipped', submitted_at: null, user: 'rajyv13' }
// and the DEPLOYMENT job started 2 minutes after creation with no wait. The
// verifier reported `deploy_approval_missing`, which sent the operator looking
// for a missing review instead of a bypassed gate.
//
// A skipped gate must never count as an approval (the whole point of
// prevent_self_review is that the person who started a run cannot authorize it),
// so the fix is a distinct, actionable reason — not a looser check.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { verifyDeployApproval } = require('../utils/deployment/releaseVerifier');
const { explain } = require('../scripts/release-approval');

const SHA = 'a'.repeat(40);
const RUN = {
    id: 51903399279,
    head_sha: SHA,
    event: 'workflow_dispatch',
    path: '.github/workflows/release-deploy.yml',
    repository: { full_name: 'ProjectHub-fie/PrimeBot' },
};

function apiWithApprovals(approvals) {
    return async (path) => {
        if (path.endsWith('/approvals')) return { ok: true, status: 200, body: approvals };
        return { ok: true, status: 200, body: RUN };
    };
}

const check = approvals => verifyDeployApproval({
    repo: 'ProjectHub-fie/PrimeBot',
    token: 'ghp_test',
    deployRunId: RUN.id,
    commitSha: SHA,
    workflowFile: 'release-deploy.yml',
    api: apiWithApprovals(approvals),
});

test('a skipped gate is reported as bypassed, never as approved', async () => {
    const result = await check([{ state: 'skipped', submitted_at: null, user: { login: 'rajyv13' } }]);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_bypassed');
});

test('a rejected review is reported as rejected', async () => {
    const result = await check([{ state: 'rejected', user: { login: 'devprojecthub' } }]);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_rejected');
});

test('no review at all is still "missing"', async () => {
    const result = await check([]);
    assert.equal(result.ok, false);
    assert.equal(result.reason, 'deploy_approval_missing');
});

test('a real approval wins even when a skip is also on record', async () => {
    const result = await check([
        { state: 'skipped', user: { login: 'rajyv13' } },
        { state: 'approved', submitted_at: '2026-12-26T06:10:00Z', user: { login: 'devprojecthub' } },
    ]);
    assert.equal(result.ok, true);
    assert.equal(result.approver, 'devprojecthub');
});

test('an approval without a user cannot authorize a rollout', async () => {
    const result = await check([{ state: 'approved', submitted_at: '2026-12-26T06:10:00Z' }]);
    assert.equal(result.ok, false);
});

test('the operator message names the bypass and what to change', () => {
    const bypass = explain('deploy_approval_bypassed');
    assert.match(bypass, /WITHOUT a review/);
    assert.match(bypass, /prevent_self_review/);
    assert.match(bypass, /did NOT start the run/);
    assert.match(explain('deploy_approval_rejected'), /REJECTED/);
    assert.match(explain('deploy_approval_missing'), /no approved review/);
});
